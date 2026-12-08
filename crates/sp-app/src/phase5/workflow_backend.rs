// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production [`sp_httpapi::WorkflowBackend`] implementing all 22 Phase 5 workflow routes plus
//! chunk-by-chunk NDJSON streaming for `POST /api/v1/replays/stream` (`P-replay-6`) and
//! `POST /api/v1/exports` (`D4-7`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, PoisonError};

use sp_artifacts::profiles::{
    CapabilityRecord, ProfileAuthorizer, ProfileLinkResolver, ProfilePage, ProfileReference,
    ProfileScanner, ProfileService, ProfileWindow, ResolvedReference,
};
use sp_artifacts::replays::{
    MemoryReplayStorage, REASON_AUTHORITY_REVOKED, REASON_DELETED, ReplayAuthorizer, ReplayEvent,
    ReplayEventKind, ReplayService, ReplayWindow, canonical_chunk_json,
};
use sp_artifacts::symbolicate::SymbolicateOptions;
use sp_artifacts::traces::{
    Evidence as TraceEvidence, ProducerLoss, analyze as analyze_trace, evaluate_error_export,
};
use sp_auth::{Permission, Scope};
use sp_control::command::{Body, CommandScope, Precondition};
use sp_control::workflow_ledger::{
    IncidentStatus, IssueActionKind as LedgerIssueActionKind, JobOverlapPolicy, JobRunState,
    NotificationChannelKind, OutboxIntentKind, OutboxIntentSpec,
};
use sp_durablefs::DurableDisk;
use sp_httpapi::Bytes;
use sp_httpapi::backends::{
    ActionRequest, AuthContext, BoxFuture, ByteChunkStream, CallerIdentity, ExportRequest,
    InvestigateRequest, LifecycleOperationView, PolicyMutationRequest, ReplayStreamResponse,
    ScopedEntityRequest, WorkflowBackend,
};
use sp_httpapi::fault_table::HttpFault;
use sp_model::timezone::{LocalResolution, Zone};
use sp_model::{
    Cause, Fault, Id, InvalidReason, SanitizedFrame, Signal, WirePayload, format_canonical_i64,
    format_canonical_u64, format_hash_hex, parse_canonical_i64, parse_canonical_u64,
};
use sp_storage::entry::EntityKind;
use sp_workflow::exports::{
    ExportRequest as WorkflowExportRequest, OrgEpochSnapshot, visibility_fingerprint,
};
use sp_workflow::incidents::{
    ActionOrigin, ConditionFreshness, ConditionState, EntityLink, HumanStatus, ImpactSeverity,
    ImpactSnapshot, IncidentAction, IncidentActionKind, IncidentState, IncidentTarget, LinkKind,
    apply_incident_action, map_condition_severity,
};
use sp_workflow::issues::{IssueAction, IssueActionKind, IssueWorkflow, apply_issue_action};
use sp_workflow::jobs::{
    CancellationPolicy, DEFAULT_GRACE_NS, DstFoldPolicy, DstGapPolicy, JobDefinition, JobState,
    OverlapPolicy, RunStatus, resolve_schedule_keys,
};
use sp_workflow::releases::relation as release_relation;

use crate::crypto::OsRng;
use crate::node::AppCore;
use crate::phase5::state_store::{
    RegressionExplanationRecord, StoredAttemptCorrection, StoredJobDefinitionMeta,
    StoredJobObserverEvidence, StoredNotificationPolicy,
};
use crate::phase5::{
    DestinationSecretRecord, JobCorrectionEntry, OutboxDeliveryMeta, authorize_caller_scope,
    caller_has_release_write, caller_is_org_admin, caller_visible_projects,
    caller_visible_projects_or_org_admin, decode_scanned_wire_record, parse_id,
    state_delete_generation, state_org_closing, state_policy_epoch, state_project_closing,
    workflow_err_to_http,
};

/// Live [`ReplayAuthorizer`] & [`ProfileAuthorizer`] backed by `AppCore`.
struct AppLiveScopeAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> ReplayAuthorizer for AppLiveScopeAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault> {
        sp_artifacts::artifacts::ArtifactAuthorizer::revalidate(
            &self.core.phase5.artifacts_authorizer,
            scope,
        )
    }

    fn allowed_projects(&self, scope: &Scope, permission: Permission) -> Vec<Id> {
        let ctl = self
            .core
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ctl.state()
            .registry()
            .projects()
            .values()
            .filter(|p| p.org == scope.org() && p.enabled && scope.allows(p.project, permission))
            .map(|p| p.project)
            .collect()
    }
}

impl<D> ProfileAuthorizer for AppLiveScopeAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault> {
        sp_artifacts::artifacts::ArtifactAuthorizer::revalidate(
            &self.core.phase5.artifacts_authorizer,
            scope,
        )
    }
}

struct SnapshotProfileScanner {
    pages: Vec<ProfilePage>,
}

impl ProfileScanner for SnapshotProfileScanner {
    fn scan_profile(
        &self,
        _scope: &Scope,
        _profile_id: Id,
        _window: &ProfileWindow,
    ) -> Result<Vec<ProfilePage>, Fault> {
        Ok(self.pages.clone())
    }
}

struct AppProfileLinkResolver;

impl ProfileLinkResolver for AppProfileLinkResolver {
    fn resolve(
        &self,
        scope: &Scope,
        refs: &[ProfileReference],
    ) -> Result<Vec<ResolvedReference>, Fault> {
        Ok(refs
            .iter()
            .map(|r| {
                let perm = match r.kind.as_str() {
                    "replay" => Permission::ReplayRead,
                    "profile" => Permission::ProfilesRead,
                    _ => Permission::TelemetryRead,
                };
                if scope.allows(r.project_id, perm) {
                    ResolvedReference {
                        reference: Some(r.clone()),
                        available: true,
                    }
                } else {
                    ResolvedReference {
                        reference: None,
                        available: false,
                    }
                }
            })
            .collect())
    }
}

/// `'static + Send` NDJSON replay stream revalidating live scope, org policy epoch, delete
/// generation, and entity deletions BEFORE EVERY frame (`P-replay-6`).
struct OwnedReplayNdjsonStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    scope: Scope,
    org: Id,
    project: Id,
    replay_id: Id,
    initial_delete_gen: u64,
    sent_open: bool,
    events: VecDeque<ReplayEvent>,
    done: bool,
}

impl<D> OwnedReplayNdjsonStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn check_live_fence(&self) -> Option<&'static str> {
        if sp_artifacts::artifacts::ArtifactAuthorizer::revalidate(
            &self.core.phase5.artifacts_authorizer,
            &self.scope,
        )
        .is_err()
        {
            return Some(REASON_AUTHORITY_REVOKED);
        }
        if !self.scope.allows(self.project, Permission::ReplayRead) {
            return Some(REASON_AUTHORITY_REVOKED);
        }
        let ctl = self
            .core
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state_delete_generation(ctl.state(), self.org) != self.initial_delete_gen {
            return Some(REASON_DELETED);
        }
        if state_org_closing(ctl.state(), self.org)
            || state_project_closing(ctl.state(), self.org, self.project)
        {
            return Some(REASON_DELETED);
        }
        let deleted = ctl.state().workflow().entity_deletions().values().any(|d| {
            d.org == self.org
                && d.project == self.project
                && d.kind == EntityKind::Replay
                && d.entity_id == self.replay_id
        });
        if deleted {
            return Some(REASON_DELETED);
        }
        None
    }
}

impl<D> ByteChunkStream for OwnedReplayNdjsonStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, HttpFault>> {
        Box::pin(async move {
            if self.done {
                return Ok(None);
            }
            if let Some(reason) = self.check_live_fence() {
                self.done = true;
                let line = format!(
                    "{{\"type\":\"revoke\",\"kind\":\"revoke\",\"reason\":\"{reason}\",\"replay\":\"{}\",\"replay_id\":\"{}\"}}\n",
                    self.replay_id, self.replay_id
                );
                return Ok(Some(Bytes::from(line)));
            }
            if !self.sent_open {
                self.sent_open = true;
                let open_line = format!(
                    "{{\"type\":\"open\",\"kind\":\"open\",\"version\":1,\"org\":\"{}\",\"project\":\"{}\",\"replay\":\"{}\",\"replay_id\":\"{}\"}}\n",
                    self.org, self.project, self.replay_id, self.replay_id
                );
                return Ok(Some(Bytes::from(open_line)));
            }
            let Some(ev) = self.events.pop_front() else {
                self.done = true;
                let end_line = format!(
                    "{{\"type\":\"end\",\"kind\":\"end\",\"replay\":\"{}\",\"replay_id\":\"{}\"}}\n",
                    self.replay_id, self.replay_id
                );
                return Ok(Some(Bytes::from(end_line)));
            };
            let is_terminal = matches!(ev.kind, ReplayEventKind::Revoke | ReplayEventKind::Error);
            let line = encode_replay_event_ndjson(&ev);
            if is_terminal {
                self.done = true;
            }
            Ok(Some(Bytes::from(line)))
        })
    }
}

fn encode_replay_event_ndjson(ev: &ReplayEvent) -> String {
    let kind_str = match ev.kind {
        ReplayEventKind::Checkpoint => "checkpoint",
        ReplayEventKind::Delta => "delta",
        ReplayEventKind::Gap => "gap",
        ReplayEventKind::Unsupported => "unsupported",
        ReplayEventKind::Revoke => "revoke",
        ReplayEventKind::Error => "error",
    };
    let through_val = if ev.kind == ReplayEventKind::Gap {
        ev.through.max(ev.sequence)
    } else {
        ev.through
    };
    let mut obj = serde_json::json!({
        "type": kind_str,
        "kind": kind_str,
        "sequence": format_canonical_u64(ev.sequence),
        "through": format_canonical_u64(through_val),
        "hash": format_hash_hex(&ev.hash),
        "previous_hash": format_hash_hex(&ev.previous_hash),
        "checkpoint_sequence": format_canonical_u64(ev.checkpoint_sequence),
        "checkpoint_hash": format_hash_hex(&ev.checkpoint_hash),
        "policy_revision": format_canonical_u64(ev.policy_revision),
        "loss": format_canonical_u64(ev.loss),
    });
    if !ev.reason.is_empty() {
        obj["reason"] = serde_json::Value::String(ev.reason.clone());
    }
    if let Some(code) = ev.code {
        obj["code"] = serde_json::Value::String(format!("{code:?}").to_ascii_lowercase());
    }
    if let Some(ref chunk) = ev.chunk
        && let Ok(raw) = canonical_chunk_json(chunk)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
    {
        obj["chunk"] = val;
    }
    let mut s = serde_json::to_string(&obj).unwrap_or_else(|_| "{\"kind\":\"error\"}".to_owned());
    s.push('\n');
    s
}

/// `'static + Send` chunk-by-chunk export stream revalidating org `policy_epoch` and
/// `delete_generation` BEFORE EVERY chunk release (`D4-7`).
struct OwnedExportChunkStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    org: Id,
    export_id: String,
    vis_fp: [u8; 32],
    next_chunk: usize,
    done: bool,
}

impl<D> ByteChunkStream for OwnedExportChunkStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, HttpFault>> {
        Box::pin(async move {
            if self.done {
                return Ok(None);
            }
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
                .unwrap_or(1)
                .max(1);
            let snap = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                OrgEpochSnapshot {
                    policy_epoch: state_policy_epoch(ctl.state(), self.org),
                    delete_generation: state_delete_generation(ctl.state(), self.org),
                }
            };
            let mgr = self
                .core
                .phase5
                .exports
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match mgr.read_chunk(
                &self.export_id,
                &self.org.to_string(),
                self.vis_fp,
                snap,
                self.next_chunk,
                now_ns,
            ) {
                Ok(chunk) => {
                    self.next_chunk += 1;
                    if chunk.last {
                        self.done = true;
                    }
                    Ok(Some(Bytes::from(chunk.data)))
                }
                Err(e) => {
                    self.done = true;
                    Err(workflow_err_to_http(e))
                }
            }
        })
    }
}

/// Production [`WorkflowBackend`] wired into [`AppCore`].
pub struct AppWorkflowBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> AppWorkflowBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        Self { core }
    }

    fn persist_incident_state(
        &self,
        org: Id,
        project: Id,
        state: &IncidentState,
        is_new: bool,
        enqueue_outbox: bool,
    ) {
        let Ok(inc_id) = state.id.parse::<Id>() else {
            return;
        };
        let _ = self
            .core
            .phase5
            .state_store
            .save_incident(org, project, inc_id, state);
        let sev = match state.severity {
            ImpactSeverity::Minor => 1,
            ImpactSeverity::Major => 2,
            ImpactSeverity::Critical => 3,
        };
        let outbox_intent = if enqueue_outbox {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let first_dest = ctl
                .state()
                .workflow()
                .notification_destinations()
                .values()
                .find(|d| d.org == org && d.enabled)
                .map(|d| d.dest_id);
            first_dest.map(|dest_id| {
                let mut payload = serde_json::to_vec(&serde_json::json!({
                    "incident_id": state.id,
                    "org": org.to_string(),
                    "project": project.to_string(),
                    "severity": sev,
                    "version": state.version,
                }))
                .unwrap_or_default();
                payload.truncate(sp_control::workflow_ledger::MAX_INTENT_PAYLOAD_BYTES);
                let payload_digest = sp_model::sha256(&payload);
                OutboxIntentSpec {
                    intent_id: OsRng.random_id(),
                    delivery_id: OsRng.random_id(),
                    kind: OutboxIntentKind::IncidentNotification,
                    target_id: dest_id,
                    payload_digest,
                    payload,
                }
            })
        } else {
            None
        };
        if is_new {
            let _ = self.core.commit_control_command(
                CommandScope::OrgScoped { org },
                Precondition::None,
                Body::UpsertIncident {
                    org,
                    project,
                    incident_id: inc_id,
                    severity: sev,
                    title: if state.title.is_empty() {
                        format!("Incident {inc_id}")
                    } else {
                        state.title.clone()
                    },
                    source_rule_id: None,
                    condition_fresh: state.freshness == ConditionFreshness::Fresh,
                    outbox_intent,
                },
            );
        } else {
            let status = match state.human_status {
                HumanStatus::Open => IncidentStatus::Open,
                HumanStatus::Acknowledged => IncidentStatus::Acknowledged,
                HumanStatus::Resolved => IncidentStatus::Resolved,
                HumanStatus::Retired => IncidentStatus::Retired,
            };
            let _ = self.core.commit_control_command(
                CommandScope::OrgScoped { org },
                Precondition::None,
                Body::TransitionIncident {
                    org,
                    project,
                    incident_id: inc_id,
                    new_status: status,
                    condition_fresh: state.freshness == ConditionFreshness::Fresh,
                    severity: sev,
                    bump_impact: false,
                    bump_ack: state.ack_revision > 0,
                    snooze_until_ns: state.snooze.as_ref().map_or(0, |s| s.until_ns),
                    maintenance_until_ns: state.maintenance.as_ref().map_or(0, |m| m.until_ns),
                    outbox_intent,
                },
            );
        }
    }

    fn caller_vis_fp(&self, caller: &CallerIdentity, org: Id, projects: &[Id]) -> [u8; 32] {
        let proj_strs: Vec<String> = projects.iter().map(Id::to_string).collect();
        let proj_refs: Vec<&str> = proj_strs.iter().map(String::as_str).collect();
        let restricted: Vec<String> = {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .registry()
                .restricted_readers()
                .values()
                .filter(|r| r.org == org && r.principal == caller.principal && r.enabled)
                .map(|r| format!("{}:{}", r.project, r.source))
                .collect()
        };
        let rest_refs: Vec<&str> = restricted.iter().map(String::as_str).collect();
        visibility_fingerprint(&org.to_string(), &proj_refs, &rest_refs)
    }

    async fn incidents_get(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let inc_id_s = req
            .id
            .as_deref()
            .or_else(|| {
                req.payload
                    .get("target_id")
                    .or_else(|| req.payload.get("incident_id"))
                    .or_else(|| req.payload.get("id"))
                    .and_then(serde_json::Value::as_str)
            })
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let inc_id = parse_id(inc_id_s)?;
        let org_s = org.to_string();
        let inc_s = inc_id.to_string();
        let deliveries: Vec<OutboxDeliveryMeta> = self
            .core
            .phase5
            .outbox_delivery_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|m| m.org == org && m.incident_id == inc_id)
            .cloned()
            .collect();
        let book = self
            .core
            .phase5
            .incident_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let reasons = self
            .core
            .phase5
            .incident_action_reasons
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for p in projects {
            if let Some(st) = book.get_incident(&org_s, &p.to_string(), &inc_s) {
                let ext_events = self
                    .core
                    .phase5
                    .incident_external_events
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, p, inc_id))
                    .cloned()
                    .unwrap_or_default();
                let mut view = incident_to_wire_json_full(st, &deliveries, &reasons, &ext_events);
                let mut externals = Vec::new();
                if let Some(link) = self
                    .core
                    .phase5
                    .gitlab_entity_links
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, p, "incident".to_owned(), inc_id))
                    .cloned()
                {
                    let mut e = serde_json::json!({
                        "provider": "gitlab",
                        "state": link.state,
                        "project": link.gitlab_project,
                        "gitlab_project": link.gitlab_project,
                    });
                    if link.iid > 0 {
                        e["iid"] = serde_json::Value::String(format_canonical_u64(link.iid));
                    }
                    if !link.url.is_empty() {
                        e["url"] = serde_json::Value::String(link.url);
                    }
                    if let Some(c) = link.code {
                        e["code"] = serde_json::Value::String(c);
                    }
                    externals.push(e);
                }
                if !externals.is_empty() {
                    view["external"] = serde_json::Value::Array(externals);
                }
                return Ok(view);
            }
        }
        Err(HttpFault::from(Cause::NotFound))
    }

    async fn incidents_related(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let inc_id_s = req
            .id
            .as_deref()
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let inc_id = parse_id(inc_id_s)?;
        let org_s = org.to_string();
        let inc_s = inc_id.to_string();
        let book = self
            .core
            .phase5
            .incident_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut found = None;
        for &p in &projects {
            if let Some(st) = book.get_incident(&org_s, &p.to_string(), &inc_s) {
                found = Some((p, st.clone()));
                break;
            }
        }
        let (proj, st) = found.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let related_incidents: Vec<serde_json::Value> = book
            .list_incidents(&org_s, &proj.to_string())
            .into_iter()
            .filter(|other| other.id != st.id)
            .take(20)
            .map(incident_to_wire_json)
            .collect();
        Ok(serde_json::json!({
            "incident_id": st.id,
            "links": st.links,
            "external_links": st.external_links,
            "related_incidents": related_incidents,
        }))
    }

    async fn queue(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let org_s = org.to_string();
        let all_deliveries: Vec<OutboxDeliveryMeta> = self
            .core
            .phase5
            .outbox_delivery_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|m| m.org == org)
            .cloned()
            .collect();
        let mut items: Vec<serde_json::Value> = Vec::new();
        let mut entries: Vec<serde_json::Value> = Vec::new();
        {
            let ib = self
                .core
                .phase5
                .incident_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let isb = self
                .core
                .phase5
                .issue_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for &p in &projects {
                let ps = p.to_string();
                let mut incs: Vec<&IncidentState> = ib
                    .list_incidents(&org_s, &ps)
                    .into_iter()
                    .filter(|i| !matches!(i.human_status, HumanStatus::Retired))
                    .collect();
                incs.sort_by(|a, b| {
                    let a_res = matches!(a.human_status, HumanStatus::Resolved);
                    let b_res = matches!(b.human_status, HumanStatus::Resolved);
                    a_res
                        .cmp(&b_res)
                        .then_with(|| b.severity.cmp(&a.severity))
                        .then_with(|| b.version.cmp(&a.version))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let reasons = self
                    .core
                    .phase5
                    .incident_action_reasons
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let ext_map = self
                    .core
                    .phase5
                    .incident_external_events
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                for inc in incs {
                    let inc_deliv: Vec<OutboxDeliveryMeta> = all_deliveries
                        .iter()
                        .filter(|m| m.incident_id.to_string() == inc.id)
                        .cloned()
                        .collect();
                    let ext_events = inc
                        .id
                        .parse::<Id>()
                        .ok()
                        .and_then(|iid| ext_map.get(&(org, p, iid)))
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let ext_count = ext_events.len() as u64;
                    entries.push(incident_to_wire_json_full(
                        inc, &inc_deliv, &reasons, ext_events,
                    ));
                    items.push(serde_json::json!({
                        "kind": "incident",
                        "id": inc.id,
                        "project": inc.project_id,
                        "title": inc.title,
                        "status": inc.human_status,
                        "severity": inc.severity,
                        "version": format_canonical_u64(inc.version.saturating_add(ext_count)),
                        "owner": inc.owner,
                    }));
                }
                if let Ok(mut iss_list) = isb.list_project(&org_s, &ps) {
                    iss_list.retain(|i| i.workflow == IssueWorkflow::Open);
                    iss_list.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ns));
                    for iss in iss_list {
                        items.push(serde_json::json!({
                            "kind": "issue",
                            "id": iss.id,
                            "project": iss.project_id,
                            "title": iss.exception_class,
                            "status": iss.workflow,
                            "version": format_canonical_u64(iss.version),
                            "owner": iss.owner,
                            "occurrences": iss.seen_occurrences.len(),
                        }));
                    }
                }
            }
        }
        let mut truncated = false;
        if let Some(lim) = req.limit
            && lim > 0
        {
            if items.len() > lim as usize {
                items.truncate(lim as usize);
            }
            if entries.len() > lim as usize {
                entries.truncate(lim as usize);
                truncated = true;
            }
        }
        let req_projects: Vec<String> = if !req.projects.is_empty() {
            req.projects.clone()
        } else {
            projects.iter().map(Id::to_string).collect()
        };
        let state_str = if entries.is_empty() { "empty" } else { "ready" };
        Ok(serde_json::json!({
            "org": org_s,
            "projects": req_projects,
            "state": state_str,
            "entries": entries,
            "sections": [{ "name": "queue", "state": state_str }],
            "truncated": truncated,
            "items": items,
        }))
    }

    async fn destinations(
        &self,
        ctx: AuthContext,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let op = req.action.as_deref().unwrap_or("list");
        let is_org_admin = caller_is_org_admin(&self.core, caller, org);
        if op == "list" || op == "read" {
            if !is_org_admin {
                let project = req_proj.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
                let _scope = authorize_caller_scope(
                    &self.core,
                    caller,
                    org,
                    project,
                    Permission::PolicyWrite,
                )?;
            }
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let secrets = self
                .core
                .phase5
                .destination_secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let dests: Vec<serde_json::Value> = ctl
                .state()
                .workflow()
                .notification_destinations()
                .values()
                .filter(|d| d.org == org)
                .map(|d| {
                    let channel_str = match d.kind {
                        NotificationChannelKind::Webhook => "webhook",
                        NotificationChannelKind::Smtp => "smtp",
                        NotificationChannelKind::Telegram => "telegram",
                    };
                    let has_secret =
                        !d.secret_ref.is_empty() || secrets.contains_key(&(org, d.dest_id));
                    serde_json::json!({
                        "id": d.dest_id.to_string(),
                        "org": d.org.to_string(),
                        "name": d.name,
                        "display": d.name,
                        "kind": channel_str,
                        "channel": channel_str,
                        "recipient_tz": d.recipient_tz,
                        "enabled": d.enabled,
                        "has_secret": has_secret,
                        "version": format_canonical_u64(d.version.max(1)),
                    })
                })
                .collect();
            return Ok(serde_json::json!({
                "org": org.to_string(),
                "destinations": dests,
            }));
        }
        if !is_org_admin {
            if let Some(project) = req_proj
                && authorize_caller_scope(&self.core, caller, org, project, Permission::PolicyWrite)
                    .is_ok()
            {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            return Err(HttpFault::from(Cause::NotFound));
        }
        let dst_obj = req.destination.as_ref().unwrap_or(&req.payload);
        match op {
            "save" | "create" | "upsert" => {
                if let Some(ref cid) = req.command_id
                    && !cid.trim().is_empty()
                    && let Some(prev) = self
                        .core
                        .phase5
                        .destination_commands
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&(org, cid.clone()))
                        .cloned()
                {
                    return Ok(prev);
                }
                let dest_id = req
                    .id
                    .as_deref()
                    .or_else(|| dst_obj.get("id").and_then(serde_json::Value::as_str))
                    .map(parse_id)
                    .transpose()?
                    .unwrap_or_else(|| OsRng.random_id());
                let existing_dest = {
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ctl.state()
                        .workflow()
                        .notification_destination(org, dest_id)
                        .cloned()
                };
                if let Some(ref exp_s) = req.expected_version
                    && !exp_s.trim().is_empty()
                {
                    let expected = parse_canonical_u64(exp_s)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let current = existing_dest.as_ref().map_or(0, |d| d.version.max(1));
                    if expected != current {
                        return Err(HttpFault::VersionConflict {
                            detail: "destination_version_conflict",
                            current_version: current,
                        });
                    }
                }
                let kind_opt = dst_obj
                    .get("channel")
                    .or_else(|| dst_obj.get("type"))
                    .or_else(|| dst_obj.get("kind"))
                    .and_then(serde_json::Value::as_str);
                let (kind, channel_str) = match kind_opt {
                    Some("webhook") => (NotificationChannelKind::Webhook, "webhook"),
                    Some("email" | "smtp") => (NotificationChannelKind::Smtp, "smtp"),
                    Some("telegram") => (NotificationChannelKind::Telegram, "telegram"),
                    Some(_) => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
                    None => match existing_dest.as_ref().map(|d| d.kind) {
                        Some(NotificationChannelKind::Smtp) => {
                            (NotificationChannelKind::Smtp, "smtp")
                        }
                        Some(NotificationChannelKind::Telegram) => {
                            (NotificationChannelKind::Telegram, "telegram")
                        }
                        _ => (NotificationChannelKind::Webhook, "webhook"),
                    },
                };
                let endpoint = dst_obj
                    .get("endpoint")
                    .or_else(|| dst_obj.get("url"))
                    .or_else(|| dst_obj.get("address"))
                    .or_else(|| dst_obj.get("chat_id"))
                    .or_else(|| dst_obj.get("chat"))
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| req.endpoint.as_ref().and_then(serde_json::Value::as_str))
                    .or_else(|| existing_dest.as_ref().map(|d| d.endpoint.as_str()))
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                    .to_owned();
                let explicit_name = req
                    .name
                    .as_deref()
                    .or_else(|| {
                        dst_obj
                            .get("name")
                            .or_else(|| dst_obj.get("display"))
                            .and_then(serde_json::Value::as_str)
                    })
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned);
                let name = explicit_name
                    .or_else(|| existing_dest.as_ref().map(|d| d.name.clone()))
                    .unwrap_or_else(|| safe_destination_display(kind, &endpoint));
                let tz = req
                    .timezone
                    .as_deref()
                    .or_else(|| {
                        dst_obj
                            .get("recipient_tz")
                            .or_else(|| dst_obj.get("timezone"))
                            .and_then(serde_json::Value::as_str)
                    })
                    .or_else(|| existing_dest.as_ref().map(|d| d.recipient_tz.as_str()))
                    .unwrap_or("UTC")
                    .to_owned();
                Zone::load(&tz)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let enabled = req
                    .enabled
                    .or_else(|| dst_obj.get("enabled").and_then(serde_json::Value::as_bool))
                    .or_else(|| existing_dest.as_ref().map(|d| d.enabled))
                    .unwrap_or(true);
                let secret_opt = dst_obj
                    .get("secret")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let secret_ref = if let Some(sec) = secret_opt {
                    self.core
                        .phase5
                        .destination_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert((org, dest_id), DestinationSecretRecord { secret: sec });
                    self.core.phase5.persist_sealed_secrets();
                    format!("secret-ref-{dest_id}")
                } else {
                    existing_dest
                        .as_ref()
                        .map(|d| d.secret_ref.clone())
                        .unwrap_or_default()
                };
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::UpsertNotificationDest {
                            org,
                            dest_id,
                            name: name.clone(),
                            kind,
                            endpoint,
                            secret_ref: secret_ref.clone(),
                            recipient_tz: tz.clone(),
                            enabled,
                        },
                    )
                    .map_err(HttpFault::from)?;
                let audit_reason = req
                    .reason
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("destination updated")
                    .to_owned();
                let _ = self.core.commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::Audit {
                        audit_id: OsRng.random_id(),
                        principal: caller.principal,
                        org,
                        action: sp_control::audit::AuditAction::PolicyChange,
                        target_id: dest_id,
                        policy_epoch: self.core.control_applied_index(),
                        outcome_code: 0,
                        request_id: ctx.request_id,
                        reason: audit_reason,
                    },
                );
                let new_ver = {
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ctl.state()
                        .workflow()
                        .notification_destination(org, dest_id)
                        .map_or(1, |d| d.version.max(1))
                };
                let dest_view = serde_json::json!({
                    "id": dest_id.to_string(),
                    "org": org.to_string(),
                    "name": name,
                    "display": name,
                    "kind": channel_str,
                    "channel": channel_str,
                    "recipient_tz": tz,
                    "enabled": enabled,
                    "has_secret": !secret_ref.is_empty(),
                    "version": format_canonical_u64(new_ver),
                });
                let resp = serde_json::json!({
                    "state": "committed",
                    "destination": dest_view,
                    "id": dest_id.to_string(),
                    "name": name,
                    "display": name,
                    "kind": channel_str,
                    "channel": channel_str,
                    "recipient_tz": tz,
                    "enabled": enabled,
                    "has_secret": !secret_ref.is_empty(),
                    "version": format_canonical_u64(new_ver),
                });
                if let Some(ref cid) = req.command_id
                    && !cid.trim().is_empty()
                {
                    let org_cmds: BTreeMap<String, serde_json::Value> = {
                        let mut cmds = self
                            .core
                            .phase5
                            .destination_commands
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        cmds.insert((org, cid.clone()), resp.clone());
                        cmds.iter()
                            .filter(|((o, _), _)| *o == org)
                            .map(|((_, k), v)| (k.clone(), v.clone()))
                            .collect()
                    };
                    let _ = self
                        .core
                        .phase5
                        .state_store
                        .save_destination_commands(org, &org_cmds);
                }
                Ok(resp)
            }
            "delete" => {
                let dest_id = req
                    .id
                    .as_deref()
                    .or_else(|| dst_obj.get("id").and_then(serde_json::Value::as_str))
                    .map(parse_id)
                    .transpose()?
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::DeleteNotificationDest { org, dest_id },
                    )
                    .map_err(HttpFault::from)?;
                self.core
                    .phase5
                    .destination_secrets
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(org, dest_id));
                self.core.phase5.persist_sealed_secrets();
                Ok(serde_json::json!({ "deleted": true, "id": dest_id.to_string() }))
            }
            _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
        }
    }

    async fn jobs_definitions(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let op = req.action.as_deref().unwrap_or("list");
        if op == "list" || op == "read" {
            let _scope = authorize_caller_scope(
                &self.core,
                caller,
                org,
                project,
                Permission::TelemetryRead,
            )?;
            let can_author =
                authorize_caller_scope(&self.core, caller, org, project, Permission::PolicyWrite)
                    .is_ok();
            let def_metas = self
                .core
                .phase5
                .job_definition_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let defs = self
                .core
                .phase5
                .job_definitions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut job_ids: BTreeSet<Id> = BTreeSet::new();
            for (o, p, jid) in def_metas.keys() {
                if *o == org && *p == project {
                    job_ids.insert(*jid);
                }
            }
            for (o, p, jid) in defs.keys() {
                if *o == org && *p == project {
                    job_ids.insert(*jid);
                }
            }
            let items: Vec<serde_json::Value> = job_ids
                .into_iter()
                .map(|jid| {
                    let meta = def_metas.get(&(org, project, jid));
                    let def = defs.get(&(org, project, jid));
                    let def_wire = job_definition_meta_to_wire_json(meta, def);
                    let rev = meta.map_or(1, |m| m.revision.max(1));
                    let retired = meta.is_some_and(|m| m.retired);
                    serde_json::json!({
                        "job_id": jid.to_string(),
                        "job": jid.to_string(),
                        "revision": format_canonical_u64(rev),
                        "retired": retired,
                        "definition": def_wire,
                    })
                })
                .collect();
            return Ok(serde_json::json!({
                "org": org.to_string(),
                "project": project.to_string(),
                "can_author": can_author,
                "definitions": items,
            }));
        }
        let _scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::PolicyWrite)?;
        let def_obj = req.definition.as_ref().unwrap_or(&req.payload);
        let job_id = req
            .job
            .as_deref()
            .or(req.id.as_deref())
            .or_else(|| def_obj.get("job_id").and_then(serde_json::Value::as_str))
            .map(parse_id)
            .transpose()?
            .unwrap_or_else(|| OsRng.random_id());
        let existing_meta = self
            .core
            .phase5
            .job_definition_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned();
        let cur_rev = existing_meta.as_ref().map_or(0u64, |m| m.revision);
        if let Some(exp_s) = req.expected_revision.as_deref() {
            let exp_rev = parse_canonical_u64(exp_s)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if exp_rev != cur_rev {
                return Err(HttpFault::VersionConflict {
                    detail: "job_definition_revision_conflict",
                    current_version: cur_rev,
                });
            }
        }
        if op == "retire" {
            let mut meta = existing_meta.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            meta.retired = true;
            meta.revision = cur_rev.saturating_add(1);
            meta.revisions_count = meta.revisions_count.saturating_add(1);
            self.core
                .phase5
                .job_definition_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((org, project, job_id), meta.clone());
            let _ = self
                .core
                .phase5
                .state_store
                .save_job_definition_meta(org, project, job_id, &meta);
            return Ok(serde_json::json!({
                "job_id": job_id.to_string(),
                "revision": format_canonical_u64(meta.revision),
                "retired": true,
            }));
        }
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);
        let parsed_meta =
            parse_job_definition_meta(def_obj, &req, cur_rev, existing_meta.as_ref(), now_ns)?;
        let zone_s = parsed_meta.timezone.as_deref().unwrap_or("UTC");
        let canonical_zone = Zone::load(zone_s)
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .name()
            .to_owned();
        let schedule_expr = parsed_meta
            .cron
            .clone()
            .unwrap_or_else(|| "0 * * * *".to_owned());
        let name = req
            .name
            .as_deref()
            .or_else(|| def_obj.get("name").and_then(serde_json::Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("job-{}", &job_id.to_string()[..8]));
        let (overlap, ledger_overlap) = match parsed_meta.overlap.as_str() {
            "skip" | "forbid" => (OverlapPolicy::Skip, JobOverlapPolicy::Forbid),
            "replace" => (OverlapPolicy::Replace, JobOverlapPolicy::Replace),
            "queue" => (OverlapPolicy::Queue, JobOverlapPolicy::Allow),
            _ => (OverlapPolicy::Allow, JobOverlapPolicy::Allow),
        };
        let enabled = req.enabled.unwrap_or(true);
        self.core
            .commit_control_command(
                CommandScope::OrgScoped { org },
                Precondition::None,
                Body::UpsertJobDef {
                    org,
                    project,
                    job_id,
                    name: name.clone(),
                    timezone: canonical_zone.clone(),
                    schedule_expr: schedule_expr.clone(),
                    grace_ns: parsed_meta.grace_ns.max(1),
                    timeout_ns: parsed_meta.max_runtime_ns.max(3_600_000_000_000),
                    overlap_policy: ledger_overlap,
                    enabled,
                },
            )
            .map_err(HttpFault::from)?;
        let def = JobDefinition {
            job_id: job_id.to_string(),
            org_id: org.to_string(),
            project_id: project.to_string(),
            name,
            zone: canonical_zone,
            overlap,
            dst_gap: DstGapPolicy::ShiftForward,
            dst_fold: DstFoldPolicy::First,
            grace_ns: parsed_meta.grace_ns,
            cancellation: CancellationPolicy::MarkCancelled,
        };
        self.core
            .phase5
            .job_definitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((org, project, job_id), def.clone());
        self.core
            .phase5
            .job_definition_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((org, project, job_id), parsed_meta.clone());
        let _ = self.core.phase5.state_store.save_job_definition_meta(
            org,
            project,
            job_id,
            &parsed_meta,
        );
        {
            let mut jb = self
                .core
                .phase5
                .job_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if jb
                .get(&org.to_string(), &project.to_string(), &job_id.to_string())
                .ok()
                .flatten()
                .is_none()
            {
                let _ = jb.put(
                    &org.to_string(),
                    &project.to_string(),
                    &JobState::new(&job_id.to_string()),
                );
            }
        }
        Ok(serde_json::json!({
            "job_id": job_id.to_string(),
            "revision": format_canonical_u64(parsed_meta.revision),
            "definition": job_definition_meta_to_wire_json(Some(&parsed_meta), Some(&def)),
            "schedule_expr": schedule_expr,
            "enabled": enabled,
        }))
    }

    async fn jobs_list(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let projects =
            caller_visible_projects(&self.core, caller, org, req_proj, Permission::TelemetryRead)?;
        let project = req_proj
            .or_else(|| projects.first().copied())
            .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let org_s = org.to_string();
        let proj_s = project.to_string();
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);
        let defs = self
            .core
            .phase5
            .job_definitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let def_metas = self
            .core
            .phase5
            .job_definition_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let observers = self
            .core
            .phase5
            .job_observers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let att_corrs = self
            .core
            .phase5
            .job_attempt_corrections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let proj_max_ev = self
            .core
            .phase5
            .job_project_max_event_ns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project))
            .copied()
            .unwrap_or(0);
        let jb = self
            .core
            .phase5
            .job_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut all_job_ids: BTreeSet<String> = BTreeSet::new();
        for (o, pp, jid) in defs.keys() {
            if *o == org && *pp == project {
                all_job_ids.insert(jid.to_string());
            }
        }
        for (o, pp, jid) in def_metas.keys() {
            if *o == org && *pp == project {
                all_job_ids.insert(jid.to_string());
            }
        }
        for (o, pp, jid) in observers.keys() {
            if *o == org && *pp == project {
                all_job_ids.insert(jid.to_string());
            }
        }
        if let Ok(book_jobs) = jb.list_project(&org_s, &proj_s) {
            for st in book_jobs {
                all_job_ids.insert(st.job_id);
            }
        }
        let after = req.after.as_deref().unwrap_or("");
        let limit = usize::try_from(req.limit.unwrap_or(50).clamp(1, 50)).unwrap_or(50);
        let mut filtered: Vec<String> = all_job_ids
            .into_iter()
            .filter(|jid| after.is_empty() || jid.as_str() > after)
            .collect();
        filtered.sort();
        let more = filtered.len() > limit;
        if more {
            filtered.truncate(limit);
        }
        let mut items = Vec::with_capacity(filtered.len());
        for jid_s in &filtered {
            let jid_parsed = jid_s.parse::<Id>().ok();
            let def_opt = jid_parsed.and_then(|jid| defs.get(&(org, project, jid)));
            let meta_opt = jid_parsed.and_then(|jid| def_metas.get(&(org, project, jid)));
            let obs_opt = jid_parsed.and_then(|jid| observers.get(&(org, project, jid)));
            let corrs = jid_parsed
                .and_then(|jid| att_corrs.get(&(org, project, jid)))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let state = jb
                .get(&org_s, &proj_s, jid_s)
                .ok()
                .flatten()
                .unwrap_or_else(|| JobState::new(jid_s));
            let eff_obs =
                effective_job_observer(obs_opt, meta_opt, &state, project, proj_max_ev, now_ns);
            let eval = evaluate_job_health_wire(
                &state,
                meta_opt,
                def_opt,
                eff_obs.as_ref(),
                corrs,
                now_ns,
            );
            let attempts_count: usize = state.runs.values().map(|r| r.attempts.len().max(1)).sum();
            let runs_count = state.runs.len();
            let version_num = (runs_count as u64)
                .saturating_add(corrs.len() as u64)
                .saturating_add(meta_opt.map_or(0, |m| m.revision))
                .saturating_add(1);
            let mut item = serde_json::json!({
                "job": jid_s,
                "job_id": jid_s,
                "project": proj_s,
                "version": format_canonical_u64(version_num),
                "erased": false,
                "runs": runs_count,
                "attempts": attempts_count.max(runs_count),
                "run_count": runs_count,
                "historical_failures": state.historical_failures,
                "health": eval.health_json,
            });
            if meta_opt.is_some() || def_opt.is_some() {
                if let Some(def) = def_opt {
                    item["name"] = serde_json::Value::String(def.name.clone());
                    item["zone"] = serde_json::Value::String(def.zone.clone());
                }
                item["definition"] = job_definition_meta_to_wire_json(meta_opt, def_opt);
            }
            items.push(item);
        }
        let state_str = if items.is_empty() { "empty" } else { "ready" };
        let mut resp = serde_json::json!({
            "org": org_s,
            "project": proj_s,
            "state": state_str,
            "permission": "telemetry.read",
            "evaluated_at_ns": format_canonical_i64(now_ns),
            "more": more,
            "sections": [{ "name": "jobs", "state": state_str }],
            "jobs": items,
        });
        if items.is_empty() {
            resp["reason"] = serde_json::Value::String("no_jobs".to_owned());
        }
        if more && let Some(last_id) = filtered.last() {
            resp["truncation"] = serde_json::json!({
                "reason": "page_limit",
                "shown": items.len(),
                "next": last_id,
            });
        }
        Ok(resp)
    }

    async fn jobs_view(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let _scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::TelemetryRead)?;
        let job_id_s = req
            .job
            .as_deref()
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let job_id = parse_id(job_id_s)?;
        let org_s = org.to_string();
        let proj_s = project.to_string();
        let jid_s = job_id.to_string();
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);
        let def_opt = self
            .core
            .phase5
            .job_definitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned();
        let meta_opt = self
            .core
            .phase5
            .job_definition_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned();
        let obs_opt = self
            .core
            .phase5
            .job_observers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned();
        let state_opt = self
            .core
            .phase5
            .job_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&org_s, &proj_s, &jid_s)
            .ok()
            .flatten();
        if def_opt.is_none() && meta_opt.is_none() && obs_opt.is_none() && state_opt.is_none() {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let state = state_opt.unwrap_or_else(|| JobState::new(&jid_s));
        let corrections = self
            .core
            .phase5
            .job_corrections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned()
            .unwrap_or_default();
        let att_corrs = self
            .core
            .phase5
            .job_attempt_corrections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned()
            .unwrap_or_default();
        let schedule_evidence = self
            .core
            .phase5
            .job_schedule_evidence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned()
            .unwrap_or_default();
        let proj_max_ev = self
            .core
            .phase5
            .job_project_max_event_ns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project))
            .copied()
            .unwrap_or(0);
        let eff_obs = effective_job_observer(
            obs_opt.as_ref(),
            meta_opt.as_ref(),
            &state,
            project,
            proj_max_ev,
            now_ns,
        );
        let eval = evaluate_job_health_wire(
            &state,
            meta_opt.as_ref(),
            def_opt.as_ref(),
            eff_obs.as_ref(),
            &att_corrs,
            now_ns,
        );
        let basis_run_id = eval
            .health_json
            .get("evidence")
            .and_then(|e| e.get("run"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let mut sorted_runs: Vec<&sp_workflow::jobs::JobRun> = state.runs.values().collect();
        sorted_runs.sort_by(|a, b| {
            b.started_ns
                .cmp(&a.started_ns)
                .then_with(|| a.id.cmp(&b.id))
        });
        let latest_occurrence = sorted_runs
            .first()
            .map(|r| r.schedule_key.clone())
            .filter(|s| !s.is_empty());
        let total_runs = sorted_runs.len();
        let total_attempts: usize = sorted_runs.iter().map(|r| r.attempts.len().max(1)).sum();
        let runs_limit = usize::try_from(req.runs_limit.unwrap_or(25).clamp(1, 100)).unwrap_or(25);
        let mut run_summaries = Vec::new();
        for run in sorted_runs.iter().take(runs_limit) {
            run_summaries.push(job_run_to_wire_json(
                &state,
                run,
                &sorted_runs,
                basis_run_id.as_deref(),
                latest_occurrence.as_deref(),
                false,
                &att_corrs,
            ));
        }
        let want_run_detail = if let Some(ref rid) = req.run {
            let found = sorted_runs.iter().find(|r| &r.id == rid).map(|run| {
                job_run_to_wire_json(
                    &state,
                    run,
                    &sorted_runs,
                    basis_run_id.as_deref(),
                    latest_occurrence.as_deref(),
                    true,
                    &att_corrs,
                )
            });
            if found.is_none() {
                return Err(HttpFault::from(Cause::NotFound));
            }
            found
        } else {
            None
        };
        let has_def = meta_opt.is_some() || def_opt.is_some();
        let def_wire = if has_def {
            Some(job_definition_meta_to_wire_json(
                meta_opt.as_ref(),
                def_opt.as_ref(),
            ))
        } else {
            None
        };
        let def_revs = if let Some(ref m) = meta_opt {
            m.revisions_count.max(1)
        } else {
            usize::from(def_wire.is_some())
        };
        let version_num = (total_runs as u64)
            .saturating_add(att_corrs.len() as u64)
            .saturating_add(meta_opt.as_ref().map_or(0, |m| m.revision))
            .saturating_add(1);
        let top_state = if eval.health_complete {
            "ready"
        } else {
            "incomplete"
        };
        let mut resp = serde_json::json!({
            "org": org_s,
            "project": proj_s,
            "job": jid_s,
            "job_id": jid_s,
            "state": top_state,
            "permission": "telemetry.read",
            "erased": false,
            "evaluated_at_ns": format_canonical_i64(now_ns),
            "sections": eval.sections_json,
            "source": {
                "version": format_canonical_u64(version_num),
                "cursor": {
                    "group": proj_s,
                    "index": format_canonical_u64((total_attempts as u64).max(1)),
                }
            },
            "health": eval.health_json,
            "observer": eval.observer_json,
            "loss": { "intervals": [], "total": 0, "affects_current_health": false },
            "compaction": { "runs": "0", "through_ns": "0" },
            "total_runs": total_runs,
            "total_attempts": total_attempts.max(total_runs),
            "definition_revisions": def_revs,
            "runs": run_summaries,
            "corrections": corrections,
            "schedule_evidence": schedule_evidence,
        });
        if !eval.health_complete {
            resp["reason"] = serde_json::Value::String("job_evidence_incomplete".to_owned());
        }
        if let Some(dw) = def_wire {
            resp["definition"] = dw;
        }
        if let Some(ref lo) = latest_occurrence {
            resp["latest_occurrence"] = serde_json::Value::String(lo.clone());
        }
        if total_runs > run_summaries.len() {
            resp["runs_truncation"] = serde_json::json!({
                "reason": "runs_limit",
                "shown": run_summaries.len(),
                "total": total_runs,
            });
        }
        if let Some(detail) = want_run_detail {
            resp["run"] = detail;
        }
        Ok(resp)
    }

    async fn jobs_schedule_evidence(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let _scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::PolicyWrite)?;
        let job_id_s = req
            .job
            .as_deref()
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let job_id = parse_id(job_id_s)?;
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);

        // If an inline `definition` is supplied, validate and upsert it into the job's metadata.
        if let Some(ref def_val) = req.definition {
            let existing_meta = self
                .core
                .phase5
                .job_definition_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(org, project, job_id))
                .cloned();
            let cur_rev = existing_meta.as_ref().map_or(0, |m| m.revision);
            let meta =
                parse_job_definition_meta(def_val, &req, cur_rev, existing_meta.as_ref(), now_ns)?;
            let zone_s = meta.timezone.as_deref().unwrap_or("UTC");
            let canonical_zone = Zone::load(zone_s)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .name()
                .to_owned();
            let def = JobDefinition {
                job_id: job_id.to_string(),
                org_id: org.to_string(),
                project_id: project.to_string(),
                name: format!("job-{}", &job_id.to_string()[..8]),
                zone: canonical_zone,
                overlap: OverlapPolicy::Allow,
                dst_gap: DstGapPolicy::Skip,
                dst_fold: DstFoldPolicy::Both,
                grace_ns: meta.grace_ns,
                cancellation: CancellationPolicy::MarkCancelled,
            };
            self.core
                .phase5
                .job_definitions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((org, project, job_id), def);
            self.core
                .phase5
                .job_definition_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((org, project, job_id), meta.clone());
            let _ = self
                .core
                .phase5
                .state_store
                .save_job_definition_meta(org, project, job_id, &meta);
        }

        // Record external observer attestation when `observer` + `observed_at_ns` are supplied.
        if let Some(ref obs_s) = req.observer {
            let obs_id = parse_id(obs_s)?;
            let observed_at_ns = req
                .observed_at_ns
                .as_deref()
                .map(parse_canonical_i64)
                .transpose()
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .unwrap_or(now_ns);
            let complete_through_ns = req
                .complete_through_ns
                .as_deref()
                .map(parse_canonical_i64)
                .transpose()
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .unwrap_or(observed_at_ns);
            if complete_through_ns > observed_at_ns {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let healthy = req.healthy.unwrap_or(true);
            let obs_rec = StoredJobObserverEvidence {
                observer: obs_id.to_string(),
                observed_at_ns,
                complete_through_ns,
                healthy,
            };
            // Join rule: newest observed_at_ns wins; equal clocks prefer unhealthy / smaller attestation.
            let saved = {
                let mut map = self
                    .core
                    .phase5
                    .job_observers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let replace = match map.get(&(org, project, job_id)) {
                    None => true,
                    Some(prev) => {
                        obs_rec.observed_at_ns > prev.observed_at_ns
                            || (obs_rec.observed_at_ns == prev.observed_at_ns
                                && ((!obs_rec.healthy && prev.healthy)
                                    || (obs_rec.healthy == prev.healthy
                                        && obs_rec.complete_through_ns < prev.complete_through_ns)))
                    }
                };
                if replace {
                    map.insert((org, project, job_id), obs_rec.clone());
                    obs_rec
                } else {
                    map.get(&(org, project, job_id)).cloned().unwrap_or(obs_rec)
                }
            };
            let _ = self
                .core
                .phase5
                .state_store
                .save_job_observer(org, project, job_id, &saved);
        }

        let def_opt = self
            .core
            .phase5
            .job_definitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned();

        let mut resolved_keys = Vec::new();
        if let Some(y) = req.payload.get("year").and_then(serde_json::Value::as_i64) {
            let def = def_opt
                .as_ref()
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            let month = req
                .payload
                .get("month")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1) as u8;
            let day = req
                .payload
                .get("day")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1) as u8;
            let hour = req
                .payload
                .get("hour")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u8;
            let min = req
                .payload
                .get("minute")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u8;
            let sec = req
                .payload
                .get("second")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u8;
            let keys = resolve_schedule_keys(
                &def.zone,
                y as i32,
                month,
                day,
                hour,
                min,
                sec,
                def.dst_gap,
                def.dst_fold,
            )
            .map_err(workflow_err_to_http)?;
            for k in keys {
                resolved_keys.push(serde_json::json!({
                    "wire": k.to_wire(),
                    "utc_instant_ns": format_canonical_i64(k.utc_instant_ns),
                    "zone": k.zone,
                    "fold": k.fold,
                }));
            }
            let entry = serde_json::json!({
                "recorded_at_ns": format_canonical_i64(now_ns),
                "zone": def.zone,
                "keys": resolved_keys,
            });
            let updated_ev = {
                let mut map = self
                    .core
                    .phase5
                    .job_schedule_evidence
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let vec = map.entry((org, project, job_id)).or_default();
                vec.push(entry);
                vec.clone()
            };
            let _ = self.core.phase5.state_store.save_job_schedule_evidence(
                org,
                project,
                job_id,
                &updated_ev,
            );
        }
        let evidence = self
            .core
            .phase5
            .job_schedule_evidence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, job_id))
            .cloned()
            .unwrap_or_default();
        Ok(serde_json::json!({
            "ok": true,
            "job": job_id.to_string(),
            "job_id": job_id.to_string(),
            "zone": def_opt.map(|d| d.zone).unwrap_or_else(|| "UTC".to_owned()),
            "resolved_keys": resolved_keys,
            "evidence": evidence,
        }))
    }

    async fn jobs_correct(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let _scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::PolicyWrite)?;
        let job_id_s = req
            .job
            .as_deref()
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let job_id = parse_id(job_id_s)?;
        let reason = req
            .reason
            .as_deref()
            .or_else(|| {
                req.payload
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
            })
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .to_owned();
        let org_s = org.to_string();
        let proj_s = project.to_string();
        let jid_s = job_id.to_string();
        let state_opt = self
            .core
            .phase5
            .job_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&org_s, &proj_s, &jid_s)
            .ok()
            .flatten();
        let has_def = self
            .core
            .phase5
            .job_definitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&(org, project, job_id));
        if state_opt.is_none() && !has_def {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);
        let cmd_id = req
            .command_id
            .as_deref()
            .and_then(|s| s.parse::<Id>().ok())
            .unwrap_or_else(|| OsRng.random_id())
            .to_string();
        let kind_raw = req
            .state
            .as_deref()
            .or(req.action.as_deref())
            .unwrap_or("cancelled");
        let norm_state = match kind_raw {
            "mark_succeeded" | "succeeded" => "succeeded",
            "mark_failed" | "failed" => "failed",
            "mark_cancelled" | "cancelled" => "cancelled",
            _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
        };
        if let Some(ref att_s) = req.attempt {
            let att_id = parse_id(att_s)?.to_string();
            let corr_ver = req
                .version
                .as_deref()
                .map(parse_canonical_u64)
                .transpose()
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .unwrap_or(1);
            if corr_ver == 0 {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let st = state_opt.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            let att = st
                .attempts
                .get(&att_id)
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            if att.terminal.is_none() {
                return Err(HttpFault::from(Cause::Conflict));
            }
            let corr_entry = StoredAttemptCorrection {
                attempt_id: att_id.clone(),
                version: corr_ver,
                state: norm_state.to_owned(),
                reason: reason.clone(),
                actor: caller.principal.to_string(),
                at_ns: now_ns,
                command: cmd_id.clone(),
            };
            let updated_att_corrs = {
                let mut map = self
                    .core
                    .phase5
                    .job_attempt_corrections
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let vec = map.entry((org, project, job_id)).or_default();
                if let Some(existing) = vec
                    .iter()
                    .find(|c| c.attempt_id == att_id && c.version == corr_ver)
                {
                    if existing.state == norm_state && existing.reason == reason {
                        return Ok(serde_json::json!({
                            "ok": true,
                            "attempt": att_id,
                            "version": format_canonical_u64(corr_ver),
                            "state": norm_state,
                        }));
                    }
                    return Err(HttpFault::from(Cause::Conflict));
                }
                if vec
                    .iter()
                    .filter(|c| c.attempt_id == att_id)
                    .any(|c| corr_ver < c.version)
                {
                    return Err(HttpFault::from(Cause::Conflict));
                }
                vec.push(corr_entry);
                vec.clone()
            };
            let _ = self.core.phase5.state_store.save_job_attempt_corrections(
                org,
                project,
                job_id,
                &updated_att_corrs,
            );
            return Ok(serde_json::json!({
                "ok": true,
                "attempt": att_id,
                "version": format_canonical_u64(corr_ver),
                "state": norm_state,
                "actor": caller.principal.to_string(),
                "at_ns": format_canonical_i64(now_ns),
                "command": cmd_id,
            }));
        }
        let run_id_opt = req
            .run
            .as_deref()
            .or_else(|| {
                req.payload
                    .get("run_id")
                    .and_then(serde_json::Value::as_str)
            })
            .map(str::to_owned);
        if let Some(ref run_s) = run_id_opt
            && let Ok(run_id) = run_s.parse::<Id>()
        {
            let (new_run_state, new_status) = match norm_state {
                "succeeded" => (JobRunState::Succeeded, RunStatus::Succeeded),
                "failed" => (JobRunState::Failed, RunStatus::Failed),
                _ => (JobRunState::Cancelled, RunStatus::Cancelled),
            };
            let _ = self.core.commit_control_command(
                CommandScope::OrgScoped { org },
                Precondition::None,
                Body::UpsertJobRun {
                    org,
                    project,
                    job_id,
                    run_id,
                    scheduled_at_ns: now_ns,
                    schedule_zone: "UTC".to_owned(),
                    schedule_fold: 0,
                    state: new_run_state,
                },
            );
            let mut jb = self
                .core
                .phase5
                .job_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Ok(Some(mut st)) = jb.get(&org_s, &proj_s, &jid_s)
                && let Some(r) = st.runs.get_mut(run_s)
            {
                r.status = new_status;
                let _ = jb.put(&org_s, &proj_s, &st);
            }
        }
        let entry = JobCorrectionEntry {
            correction_id: cmd_id,
            job_id: jid_s,
            run_id: run_id_opt,
            kind: norm_state.to_owned(),
            actor: caller.principal.to_string(),
            reason,
            recorded_at_ns: now_ns,
            details: req.payload,
        };
        let updated_corr = {
            let mut map = self
                .core
                .phase5
                .job_corrections
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vec = map.entry((org, project, job_id)).or_default();
            vec.push(entry.clone());
            vec.clone()
        };
        let _ =
            self.core
                .phase5
                .state_store
                .save_job_corrections(org, project, job_id, &updated_corr);
        Ok(serde_json::json!({
            "ok": true,
            "correction": entry,
        }))
    }

    async fn releases_register(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if !caller_is_org_admin(&self.core, caller, org)
            && !caller_has_release_write(&self.core, caller, org, project)
        {
            let _scope = authorize_caller_scope(
                &self.core,
                caller,
                org,
                project,
                Permission::ArtifactsWrite,
            )?;
        }
        let rel_obj = req.release.as_ref().and_then(serde_json::Value::as_object);
        let rel_str = req.release.as_ref().and_then(serde_json::Value::as_str);
        let release_id = rel_str
            .or_else(|| {
                rel_obj
                    .and_then(|o| o.get("id"))
                    .and_then(serde_json::Value::as_str)
            })
            .or(req.id.as_deref())
            .or_else(|| {
                req.payload
                    .get("release_id")
                    .and_then(serde_json::Value::as_str)
            })
            .map(parse_id)
            .transpose()?
            .unwrap_or_else(|| OsRng.random_id());

        if req.action.as_deref() == Some("deploy") {
            let env = req
                .environment
                .as_deref()
                .or_else(|| {
                    req.payload
                        .get("environment")
                        .and_then(serde_json::Value::as_str)
                })
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .to_owned();
            let deploy_id = OsRng.random_id();
            self.core
                .commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::RecordDeploy {
                        org,
                        project,
                        deploy_id,
                        release_id,
                        environment: env.clone(),
                        actor: caller.principal,
                    },
                )
                .map_err(HttpFault::from)?;
            return Ok(serde_json::json!({
                "deploy_id": deploy_id.to_string(),
                "release_id": release_id.to_string(),
                "environment": env,
            }));
        }

        let version_label = rel_obj
            .and_then(|o| {
                o.get("display_label")
                    .or_else(|| o.get("label"))
                    .or_else(|| o.get("version"))
                    .and_then(serde_json::Value::as_str)
            })
            .or(req.version.as_deref())
            .or(req.label.as_deref())
            .or_else(|| {
                req.payload
                    .get("version")
                    .and_then(serde_json::Value::as_str)
            })
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .to_owned();
        let commit_sha = rel_obj
            .and_then(|o| o.get("commit_sha").and_then(serde_json::Value::as_str))
            .or(req.commit_sha.as_deref())
            .or_else(|| {
                req.payload
                    .get("commit_sha")
                    .and_then(serde_json::Value::as_str)
            })
            .unwrap_or("")
            .to_owned();
        let build_id_str = rel_obj
            .and_then(|o| o.get("build_id").and_then(serde_json::Value::as_str))
            .or(req.build_id.as_deref())
            .or(req.build.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| release_id.to_string());
        let build_time_ns_str = rel_obj
            .and_then(|o| o.get("build_time_ns").and_then(serde_json::Value::as_str))
            .or(req.build_time_ns.as_deref())
            .unwrap_or("0")
            .to_owned();
        let debug_artifacts = rel_obj
            .and_then(|o| o.get("debug_artifacts"))
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        let mut parents = Vec::new();
        for p_str in &req.parents {
            parents.push(parse_id(p_str)?);
        }
        if parents.is_empty()
            && let Some(arr) = rel_obj
                .and_then(|o| o.get("parents"))
                .or_else(|| req.payload.get("parents"))
                .and_then(serde_json::Value::as_array)
        {
            for v in arr {
                if let Some(s) = v.as_str() {
                    parents.push(parse_id(s)?);
                }
            }
        }
        let existing_meta = self
            .core
            .phase5
            .state_store
            .load_release_meta(org, project, release_id);
        let prev_rev: u64 = existing_meta
            .as_ref()
            .and_then(|m| m.get("revision").and_then(serde_json::Value::as_str))
            .and_then(|s| parse_canonical_u64(s).ok())
            .unwrap_or(0);
        let cmd_id_s = req.command_id.as_deref().unwrap_or("");
        if let Some(ref em) = existing_meta {
            let prev_cmd = em
                .get("last_command_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let prev_build = em
                .get("build_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let prev_label = em
                .get("label")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if !cmd_id_s.is_empty()
                && prev_cmd == cmd_id_s
                && prev_build == build_id_str
                && prev_label == version_label
                && let Some(receipt) = em.get("last_receipt")
            {
                return Ok(receipt.clone());
            }
            if prev_build != build_id_str {
                return Err(HttpFault::VersionConflict {
                    detail: "release_conflict",
                    current_version: prev_rev,
                });
            }
        }
        if let Some(exp_s) = rel_obj
            .and_then(|o| o.get("revision"))
            .and_then(serde_json::Value::as_str)
            && let Ok(exp_rev) = parse_canonical_u64(exp_s)
            && exp_rev != prev_rev
        {
            return Err(HttpFault::VersionConflict {
                detail: "release_conflict",
                current_version: prev_rev,
            });
        }
        let next_rev = prev_rev.saturating_add(1);
        let mut label_history: Vec<serde_json::Value> = existing_meta
            .as_ref()
            .and_then(|m| m.get("label_history").and_then(serde_json::Value::as_array))
            .cloned()
            .unwrap_or_default();
        label_history.push(serde_json::json!({
            "revision": format_canonical_u64(next_rev),
            "label": version_label,
        }));
        self.core
            .commit_control_command(
                CommandScope::OrgScoped { org },
                Precondition::None,
                Body::UpsertRelease {
                    org,
                    project,
                    release_id,
                    version_label: version_label.clone(),
                    commit_sha: commit_sha.clone(),
                    parent_releases: parents.clone(),
                },
            )
            .map_err(HttpFault::from)?;
        if prev_rev == 0 {
            crate::phase5::enqueue_event_for_org(
                &self.core,
                org,
                project,
                "release.registered",
                "release",
                release_id,
                None,
            );
        }
        let public_meta = serde_json::json!({
            "id": release_id.to_string(),
            "build_id": build_id_str,
            "label": version_label,
            "revision": format_canonical_u64(next_rev),
            "build_time_ns": build_time_ns_str,
            "debug_artifacts": debug_artifacts,
            "label_history": label_history,
        });
        let receipt = serde_json::json!({
            "release_id": release_id.to_string(),
            "id": release_id.to_string(),
            "org": org.to_string(),
            "project": project.to_string(),
            "version": version_label,
            "revision": format_canonical_u64(next_rev),
            "commit_sha": commit_sha,
            "parents": parents.iter().map(Id::to_string).collect::<Vec<_>>(),
            "release": public_meta,
        });
        let mut stored_meta = public_meta;
        stored_meta["last_command_id"] = serde_json::Value::String(cmd_id_s.to_owned());
        stored_meta["last_receipt"] = receipt.clone();
        let _ =
            self.core
                .phase5
                .state_store
                .save_release_meta(org, project, release_id, &stored_meta);
        Ok(receipt)
    }

    async fn evidence_frames(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let include_sources = req.include_sources.unwrap_or(false);
        let build_s = req
            .build
            .as_deref()
            .or(req.build_id.as_deref())
            .or_else(|| req.release.as_ref().and_then(serde_json::Value::as_str))
            .or_else(|| {
                req.payload
                    .get("build_id")
                    .and_then(serde_json::Value::as_str)
            })
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let build = parse_id(build_s)?;

        let raw_frames = req
            .frames
            .clone()
            .or_else(|| {
                req.payload
                    .get("frames")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
            })
            .unwrap_or_default();
        let mut frames = Vec::with_capacity(raw_frames.len());
        for f in raw_frames {
            let module = f
                .get("module_id")
                .or_else(|| f.get("module"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("app")
                .to_owned();
            let artifact_id = f
                .get("artifact_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let function = f
                .get("function")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let line = f
                .get("line")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u32;
            let column = f
                .get("column")
                .and_then(serde_json::Value::as_u64)
                .map(|c| c as u32);
            let in_app = f
                .get("in_app")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let is_async = f
                .get("async")
                .or_else(|| f.get("is_async"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            frames.push(SanitizedFrame {
                module_id: module,
                artifact_id,
                function,
                line,
                column,
                in_app,
                is_async,
            });
        }

        let scope = match authorize_caller_scope(
            &self.core,
            caller,
            org,
            project,
            Permission::ArtifactsRead,
        ) {
            Ok(sc) => sc,
            Err(_) => {
                let _tele = authorize_caller_scope(
                    &self.core,
                    caller,
                    org,
                    project,
                    Permission::TelemetryRead,
                )?;
                let out_frames: Vec<serde_json::Value> = frames
                    .into_iter()
                    .map(|orig| {
                        serde_json::json!({
                            "original": {
                                "module": orig.module_id,
                                "module_id": orig.module_id,
                                "artifact_id": orig.artifact_id,
                                "function": orig.function,
                                "line": orig.line,
                                "column": orig.column,
                                "in_app": orig.in_app,
                                "async": orig.is_async,
                            },
                            "build": build.to_string(),
                            "reason": "artifact_read_not_granted",
                            "source": { "state": "withheld", "reason": "source_grant_required" },
                        })
                    })
                    .collect();
                return Ok(serde_json::json!({
                    "org": org.to_string(),
                    "project": project.to_string(),
                    "build": build.to_string(),
                    "state": "ready",
                    "sections": [{ "name": "frames", "state": "ready" }],
                    "frames": out_frames,
                }));
            }
        };
        let has_raw_read =
            authorize_caller_scope(&self.core, caller, org, project, Permission::RawRead).is_ok();
        let source_denied = include_sources && !has_raw_read;
        let effective_include_sources = include_sources && has_raw_read;

        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
        let sym = self.core.phase5.symbolicator.clone();
        let resolved = tokio::task::spawn_blocking(move || {
            sym.resolve(
                &scope,
                project,
                build,
                &frames,
                SymbolicateOptions {
                    include_sources: effective_include_sources,
                },
                now_ns,
            )
        })
        .await
        .map_err(|_| HttpFault::from(Cause::FailedClosed))?
        .map_err(HttpFault::from)?;

        let out_frames: Vec<serde_json::Value> = resolved
            .into_iter()
            .map(|sf| {
                let source_obj = if source_denied {
                    serde_json::json!({ "state": "withheld", "reason": "source_grant_required" })
                } else if !include_sources {
                    serde_json::json!({ "state": "withheld", "reason": "sources_not_requested" })
                } else if sf.resolved.is_none() {
                    serde_json::json!({ "state": "absent", "reason": "frame_not_mapped" })
                } else {
                    match &sf.source_context {
                        Some(ctx) => serde_json::json!({
                            "state": "present",
                            "context": ctx,
                        }),
                        None => {
                            serde_json::json!({ "state": "absent", "reason": "no_source_content" })
                        }
                    }
                };
                let reason_val = if source_denied {
                    serde_json::Value::String("source_context_denied".to_owned())
                } else {
                    serde_json::to_value(sf.reason).unwrap_or_default()
                };
                let mut frame_obj = serde_json::json!({
                    "original": {
                        "module": sf.original.module_id,
                        "module_id": sf.original.module_id,
                        "artifact_id": sf.original.artifact_id,
                        "function": sf.original.function,
                        "line": sf.original.line,
                        "column": sf.original.column,
                        "in_app": sf.original.in_app,
                        "async": sf.original.is_async,
                    },
                    "build": sf.build.to_string(),
                    "reason": reason_val,
                    "source": source_obj,
                    "source_context": if effective_include_sources { sf.source_context } else { None },
                });
                if !source_denied
                    && let Some(ref res) = sf.resolved
                {
                    frame_obj["resolved"] = serde_json::to_value(res).unwrap_or_default();
                    frame_obj["map_sha256"] =
                        serde_json::Value::String(format_hash_hex(&sf.map_sha256));
                }
                frame_obj
            })
            .collect();
        Ok(serde_json::json!({
            "org": org.to_string(),
            "project": project.to_string(),
            "build": build.to_string(),
            "build_id": build.to_string(),
            "state": "ready",
            "sections": [],
            "frames": out_frames,
        }))
    }

    async fn evidence_release(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let is_admin = caller_is_org_admin(&self.core, caller, org);
        if !is_admin {
            // A project reader with telemetry.read gets a typed 200 not_available naming org admin;
            // strangers and wrong scopes get 404 NotFound (indistinguishable from missing release).
            authorize_caller_scope(&self.core, caller, org, project, Permission::TelemetryRead)?;
            return Ok(serde_json::json!({
                "org": org.to_string(),
                "project": project.to_string(),
                "state": "not_available",
                "reason": "release_records_need_org_admin",
                "parents": [],
                "children": [],
                "comparisons": [],
                "regressions": [],
                "sections": [{
                    "name": "release",
                    "state": "not_available",
                    "reason": "release_records_need_org_admin",
                }],
                "relations": {},
            }));
        }
        let rel_s = req
            .release
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let rel_id = parse_id(rel_s)?;
        let graph = {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.core.phase5.release_graph_for(&ctl, org, project)
        };
        let Some(rel) = graph.get(&rel_id.to_string()).cloned() else {
            return Err(HttpFault::from(Cause::NotFound));
        };
        let mut relations = BTreeMap::new();
        let mut children = Vec::new();
        for (other_id, other_rel) in &graph {
            let order = release_relation(&graph, &rel.id, other_id);
            relations.insert(
                other_id.clone(),
                serde_json::to_value(order).unwrap_or_default(),
            );
            if other_rel.parents.iter().any(|p| p == &rel.id) {
                children.push(other_id.clone());
            }
        }
        children.sort();
        let parents: Vec<serde_json::Value> = rel
            .parents
            .iter()
            .map(|pid| {
                serde_json::json!({
                    "id": pid,
                    "known": graph.contains_key(pid),
                })
            })
            .collect();
        let comparisons: Vec<serde_json::Value> = req
            .compare
            .iter()
            .map(|other_id| {
                let ord = if !graph.contains_key(other_id) {
                    "unknown".to_owned()
                } else {
                    match release_relation(&graph, &rel.id, other_id) {
                        sp_workflow::releases::ReleaseOrder::Same => "same".to_owned(),
                        sp_workflow::releases::ReleaseOrder::Ancestor => "ancestor".to_owned(),
                        sp_workflow::releases::ReleaseOrder::Descendant => "descendant".to_owned(),
                        sp_workflow::releases::ReleaseOrder::Concurrent => "concurrent".to_owned(),
                        sp_workflow::releases::ReleaseOrder::Unknown => "unknown".to_owned(),
                    }
                };
                serde_json::json!({
                    "release": other_id,
                    "order": ord,
                })
            })
            .collect();
        let stored_meta = self
            .core
            .phase5
            .state_store
            .load_release_meta(org, project, rel_id);
        let rel_wire = stored_meta.unwrap_or_else(|| {
            serde_json::json!({
                "id": rel.id,
                "build_id": rel.id,
                "label": rel.version,
                "revision": "1",
                "build_time_ns": "0",
                "debug_artifacts": [],
                "label_history": [{ "revision": "1", "label": rel.version }],
            })
        });
        let has_unknown_parent = parents
            .iter()
            .any(|p| p.get("known").and_then(serde_json::Value::as_bool) == Some(false));
        let rel_state = if has_unknown_parent {
            "incomplete"
        } else {
            "ready"
        };
        let regressions: Vec<serde_json::Value> = {
            let map = self
                .core
                .phase5
                .issue_regressions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut out = Vec::new();
            for ((o, p, _), list) in map.iter() {
                if *o == org && *p == project {
                    for r in list {
                        if r.evidence_release.as_deref() == Some(rel.id.as_str()) {
                            out.push(regression_explanation_to_wire_json(r, true));
                        }
                    }
                }
            }
            out
        };
        let reg_section_state = if regressions.is_empty() {
            "empty"
        } else {
            "ready"
        };
        Ok(serde_json::json!({
            "org": org.to_string(),
            "project": project.to_string(),
            "state": rel_state,
            "release": rel_wire,
            "parents": parents,
            "children": children,
            "comparisons": comparisons,
            "regressions": regressions,
            "sections": [
                { "name": "release", "state": rel_state },
                { "name": "regression", "state": reg_section_state },
            ],
            "relations": relations,
        }))
    }

    async fn evidence_issue(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let has_telemetry_read =
            authorize_caller_scope(&self.core, caller, org, project, Permission::TelemetryRead)
                .is_ok();
        let is_admin = caller_is_org_admin(&self.core, caller, org);
        if !is_admin && !has_telemetry_read {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let issue_s = req
            .issue
            .as_deref()
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let issue_id = parse_id(issue_s)?;
        let issue_id_s = issue_id.to_string();
        let issue_opt = self
            .core
            .phase5
            .issue_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&org.to_string(), &project.to_string(), &issue_id_s)
            .map_err(workflow_err_to_http)?;
        let Some(issue) = issue_opt else {
            return Err(HttpFault::from(Cause::NotFound));
        };
        let rel_graph = {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.core.phase5.release_graph_for(&ctl, org, project)
        };
        let occ_rels = self
            .core
            .phase5
            .occurrence_releases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let fp_hex = format_hash_hex(&issue.fingerprint);
        let workflow_str = match issue.workflow {
            IssueWorkflow::Open => "open",
            IssueWorkflow::Resolved => "resolved",
            IssueWorkflow::Ignored => "ignored",
        };
        let occurrences: Vec<serde_json::Value> = issue
            .seen_occurrences
            .iter()
            .map(|occ_id| {
                let occ_rel = occ_rels
                    .get(&(org, project, occ_id.clone()))
                    .and_then(|o| o.as_ref());
                let known_ancestry = occ_rel.is_some_and(|rid| rel_graph.contains_key(rid));
                let mut o = serde_json::json!({
                    "occurrence_id": occ_id,
                    "record_id": occ_id,
                    "grouping_version": issue.grouping_version,
                    "fingerprint": fp_hex,
                    "event_time_ns": format_canonical_i64(issue.last_seen_ns.max(1)),
                    "arrival_time_ns": format_canonical_i64(issue.last_seen_ns.max(1)),
                    "ancestry": if known_ancestry { "known" } else { "unknown" },
                    "freshness": "fresh",
                    "late": false,
                });
                if let Some(rid) = occ_rel {
                    o["release_id"] = serde_json::Value::String(rid.clone());
                }
                o
            })
            .collect();
        let late_history: Vec<serde_json::Value> = Vec::new();
        let res_frontier: Vec<String> = issue.resolution_frontier.to_vec();
        let fixed_desc: Vec<String> = issue.fixed_descendants.to_vec();
        let obs_rels: Vec<String> = issue.observed_releases.clone();
        let occ_detail_section = if has_telemetry_read {
            serde_json::json!({ "name": "occurrence_detail", "state": "ready" })
        } else {
            serde_json::json!({
                "name": "occurrence_detail",
                "state": "not_available",
                "reason": "occurrence_needs_telemetry_read",
            })
        };
        let mut grouping_obj = serde_json::json!({
            "grouping_version": issue.grouping_version,
            "fingerprint": fp_hex,
            "workflow": workflow_str,
            "revision": format_canonical_u64(issue.version),
            "resolution_frontier": res_frontier,
            "observed_releases": obs_rels,
            "fixed_descendants": fixed_desc,
            "migration_links": [],
        });
        if let Some(rt) = issue.resolution_time_ns {
            grouping_obj["resolution_time_ns"] =
                serde_json::Value::String(format_canonical_i64(rt));
        }
        let reg_explanations: Vec<serde_json::Value> = self
            .core
            .phase5
            .issue_regressions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, issue_id))
            .map(|list| {
                list.iter()
                    .map(|r| regression_explanation_to_wire_json(r, false))
                    .collect()
            })
            .unwrap_or_default();
        let reg_section_state = if reg_explanations.is_empty() {
            "empty"
        } else {
            "ready"
        };
        let mut issue_resp = serde_json::json!({
            "org": org.to_string(),
            "project": project.to_string(),
            "issue": issue.id,
            "state": "ready",
            "grouping": grouping_obj,
            "occurrences": occurrences,
            "late_history": late_history,
            "regression": { "explanations": reg_explanations },
            "sections": [
                { "name": "issue", "state": "ready" },
                { "name": "regression", "state": reg_section_state },
                occ_detail_section,
            ],
            "fingerprint_hex": fp_hex,
            "version": format_canonical_u64(issue.version),
        });
        if let Some(link) = self
            .core
            .phase5
            .gitlab_entity_links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(org, project, "issue".to_owned(), issue_id))
            .cloned()
        {
            let mut ext = serde_json::json!({
                "provider": "gitlab",
                "state": link.state,
                "project": link.gitlab_project,
                "gitlab_project": link.gitlab_project,
            });
            if link.iid > 0 {
                ext["iid"] = serde_json::Value::String(format_canonical_u64(link.iid));
            }
            if !link.url.is_empty() {
                ext["url"] = serde_json::Value::String(link.url);
            }
            if let Some(c) = link.code {
                ext["code"] = serde_json::Value::String(c);
            }
            issue_resp["external"] = serde_json::Value::Array(vec![ext]);
        }
        Ok(issue_resp)
    }

    async fn evidence_occurrence(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let occ_filter = req
            .occurrence
            .as_deref()
            .or(req.id.as_deref())
            .map(parse_id)
            .transpose()?;
        let issue_str = req
            .issue
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref iss_s) = issue_str {
            let iss_id = parse_id(iss_s)?;
            let iss_opt = self
                .core
                .phase5
                .issue_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&org.to_string(), &project.to_string(), &iss_id.to_string())
                .map_err(workflow_err_to_http)?;
            let Some(issue) = iss_opt else {
                return Err(HttpFault::from(Cause::NotFound));
            };
            if let Some(occ_id) = occ_filter {
                let occ_s = occ_id.to_string();
                if !issue.seen_occurrences.iter().any(|s| s == &occ_s) {
                    return Err(HttpFault::from(Cause::NotFound));
                }
            }
        }
        let scope = match authorize_caller_scope(
            &self.core,
            caller,
            org,
            project,
            Permission::TelemetryRead,
        ) {
            Ok(sc) => sc,
            Err(err) => {
                if caller_is_org_admin(&self.core, caller, org) {
                    let mut resp = serde_json::json!({
                        "org": org.to_string(),
                        "project": project.to_string(),
                        "state": "not_available",
                        "reason": "occurrence_needs_telemetry_read",
                        "sections": [{
                            "name": "occurrence",
                            "state": "not_available",
                            "reason": "occurrence_needs_telemetry_read",
                        }],
                    });
                    if let Some(oid) = occ_filter {
                        resp["occurrence"] = serde_json::Value::String(oid.to_string());
                    }
                    if let Some(ref is) = issue_str {
                        resp["issue"] = serde_json::Value::String(is.clone());
                    }
                    return Ok(resp);
                }
                return Err(err);
            }
        };
        let (rows, _wm) = self
            .core
            .scan_signal_durable(&scope, &[project], Signal::Error, i64::MIN, i64::MAX)
            .await
            .map_err(HttpFault::from)?;
        let mut matches = Vec::new();
        let mut detail_opt: Option<serde_json::Value> = None;
        for row in &rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::Error(err) = wire.payload
            {
                if let Some(want) = occ_filter
                    && wire.id != want
                    && err.occurrence_id != want
                {
                    continue;
                }
                let export_decision = evaluate_error_export(&err, None);
                let frames_wire: Vec<serde_json::Value> = err
                    .frames
                    .iter()
                    .map(|f| {
                        let mut fo = serde_json::json!({
                            "module": f.module_id,
                            "module_id": f.module_id,
                            "artifact_id": f.artifact_id,
                            "function": f.function,
                            "line": f.line,
                            "in_app": f.in_app,
                            "async": f.is_async,
                        });
                        if let Some(col) = f.column {
                            fo["column"] = serde_json::json!(col);
                        }
                        fo
                    })
                    .collect();
                if detail_opt.is_none() {
                    let mut d = serde_json::json!({
                        "exception_class": err.exception_class,
                        "mechanism": err.mechanism,
                        "handled": err.handled,
                        "fatal": err.fatal,
                        "code": err.code,
                        "build_id": err.build_id.to_string(),
                        "frames": frames_wire,
                    });
                    if let Some(ref tpl) = err.template_id {
                        d["template_id"] = serde_json::Value::String(tpl.clone());
                    }
                    if let Some(rid) = err.release_id {
                        d["release_id"] = serde_json::Value::String(rid.to_string());
                    }
                    if let Some(tid) = err.trace_id {
                        d["trace_id"] = serde_json::Value::String(tid.to_string());
                    }
                    if let Some(sid) = err.span_id {
                        d["span_id"] = serde_json::Value::String(sid.to_string());
                    }
                    if let Some(rpid) = err.replay_id {
                        d["replay_id"] = serde_json::Value::String(rpid.to_string());
                    }
                    if let Some(pfid) = err.profile_id {
                        d["profile_id"] = serde_json::Value::String(pfid.to_string());
                    }
                    if let Some(runid) = err.run_id {
                        d["run_id"] = serde_json::Value::String(runid.to_string());
                    }
                    if let Some(ref eg) = err.exception_graph {
                        let nodes: Vec<serde_json::Value> = eg
                            .nodes
                            .iter()
                            .enumerate()
                            .map(|(i, n)| {
                                serde_json::json!({
                                    "id": i,
                                    "exception_class": n.exception_class,
                                    "frames": n.frames.iter().map(|f| {
                                        let mut fo = serde_json::json!({
                                            "module_id": f.module_id,
                                            "artifact_id": f.artifact_id,
                                            "function": f.function,
                                            "line": f.line,
                                            "in_app": f.in_app,
                                            "async": f.is_async,
                                        });
                                        if let Some(col) = f.column {
                                            fo["column"] = serde_json::json!(col);
                                        }
                                        fo
                                    }).collect::<Vec<_>>(),
                                    "context_suppressed": n.context_suppressed,
                                })
                            })
                            .collect();
                        let edges: Vec<serde_json::Value> = eg
                            .edges
                            .iter()
                            .map(|e| {
                                let mut eo = serde_json::json!({
                                    "from": e.from,
                                    "to": e.to,
                                    "kind": e.kind.as_str(),
                                });
                                if let Some(ord) = e.ordinal {
                                    eo["ordinal"] = serde_json::json!(ord);
                                }
                                eo
                            })
                            .collect();
                        d["exception_graph"] = serde_json::json!({
                            "nodes": nodes,
                            "edges": edges,
                            "reasons": eg.reasons,
                        });
                    }
                    detail_opt = Some(d);
                }
                matches.push(serde_json::json!({
                    "occurrence_id": err.occurrence_id.to_string(),
                    "record_id": wire.id.to_string(),
                    "observed_at_ns": format_canonical_i64(wire.observed_at_ns),
                    "build_id": err.build_id.to_string(),
                    "exception_class": err.exception_class,
                    "mechanism": err.mechanism,
                    "template_id": err.template_id,
                    "code": err.code,
                    "trace_id": err.trace_id.map(|t| t.to_string()),
                    "span_id": err.span_id.map(|s| s.to_string()),
                    "frames": frames_wire,
                    "independent_export": export_decision.export,
                }));
            }
        }
        if occ_filter.is_some() && matches.is_empty() {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let occ_id_out = occ_filter
            .map(|o| o.to_string())
            .or_else(|| {
                matches
                    .first()
                    .and_then(|m| m.get("occurrence_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let state_str = if detail_opt.is_some() {
            "ready"
        } else {
            "empty"
        };
        let mut resp = serde_json::json!({
            "org": org.to_string(),
            "project": project.to_string(),
            "occurrence": occ_id_out,
            "state": state_str,
            "sections": [{ "name": "occurrence", "state": state_str }],
            "occurrences": matches,
        });
        if let Some(iss) = issue_str {
            resp["issue"] = serde_json::Value::String(iss);
        }
        if let Some(detail) = detail_opt {
            resp["detail"] = detail;
        }
        Ok(resp)
    }

    async fn traces_view(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let projects =
            caller_visible_projects(&self.core, caller, org, req_proj, Permission::TelemetryRead)?;
        let project = *projects
            .first()
            .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::TelemetryRead)?;
        let trace_s = req
            .trace
            .as_deref()
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let trace_id = parse_id(trace_s)?;
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);
        let window_bounds = if req.window.is_some() {
            Some(parse_window_value(req.window.as_ref(), now_ns)?)
        } else {
            None
        };
        let (span_rows, _wm) = self
            .core
            .scan_signal_durable(&scope, &projects, Signal::Span, i64::MIN, i64::MAX)
            .await
            .map_err(HttpFault::from)?;
        let mut spans = Vec::new();
        let mut reported_wall_ns = Vec::new();
        let mut span_service_ids = BTreeSet::new();
        for row in &span_rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::Span(sp) = wire.payload
                && sp.trace_id == trace_id
            {
                if let Some((win_start, win_end)) = window_bounds {
                    let sp_start = sp.start.wall_ns;
                    let sp_end = sp.end.as_ref().map_or(sp_start, |e| e.wall_ns);
                    if sp_end < win_start || sp_start > win_end {
                        continue;
                    }
                }
                span_service_ids.insert(wire.resource.service_id);
                spans.push(sp);
                reported_wall_ns.push(wire.observed_at_ns);
            }
        }
        if spans.is_empty() {
            if window_bounds.is_some() {
                return Ok(serde_json::json!({
                    "org": org.to_string(),
                    "project": project.to_string(),
                    "trace": trace_id.to_string(),
                    "state": "empty",
                    "reason": "no_spans_in_window",
                    "partial": false,
                    "sections": [{ "name": "trace", "state": "empty", "reason": "no_spans_in_window" }],
                    "span_count": 0,
                    "trees": [],
                }));
            }
            return Err(HttpFault::from(Cause::NotFound));
        }
        let (loss_rows, _) = self
            .core
            .scan_signal_durable(&scope, &projects, Signal::Loss, i64::MIN, i64::MAX)
            .await
            .unwrap_or_default();
        let mut losses = Vec::new();
        for row in &loss_rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && span_service_ids.contains(&wire.resource.service_id)
                && let WirePayload::Loss(l) = wire.payload
                && l.signal == Signal::Span
            {
                let reason_s = match l.reason {
                    sp_model::LossReason::ExportTimeout => "transport".to_owned(),
                    other => other.as_str().to_owned(),
                };
                losses.push(ProducerLoss {
                    source: l.source.to_string(),
                    producer: l.producer.to_string(),
                    start_ns: l.start_ns,
                    end_ns: l.end_ns,
                    reason: reason_s,
                    count: l.count,
                });
            }
        }
        let ev = TraceEvidence {
            reported_wall_ns,
            losses,
        };
        let analysis = analyze_trace(&spans, &ev)
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let path_val = trace_path_to_wire_json(&analysis);
        let trees_val = path_val
            .get("trees")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        // Resolve authorized span targets (jobs, replays, profiles, errors) under caller's own scope.
        let can_replay =
            authorize_caller_scope(&self.core, caller, org, project, Permission::ReplayRead)
                .is_ok();
        let can_profile =
            authorize_caller_scope(&self.core, caller, org, project, Permission::ProfilesRead)
                .is_ok();
        let any_replay_ref = spans.iter().any(|s| s.replay_id.is_some());
        let any_profile_ref = spans.iter().any(|s| s.profile_id.is_some());
        let replay_ids_present: BTreeSet<Id> = if can_replay && any_replay_ref {
            let r_scope =
                authorize_caller_scope(&self.core, caller, org, project, Permission::ReplayRead)?;
            let (r_rows, _) = self
                .core
                .scan_signal_durable(&r_scope, &projects, Signal::ReplayChunk, i64::MIN, i64::MAX)
                .await
                .unwrap_or_default();
            r_rows
                .iter()
                .filter_map(decode_scanned_wire_record)
                .filter_map(|w| match w.payload {
                    WirePayload::ReplayChunk(c) => Some(c.replay_id),
                    _ => None,
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        let profile_ids_present: BTreeSet<Id> = if can_profile && any_profile_ref {
            let p_scope =
                authorize_caller_scope(&self.core, caller, org, project, Permission::ProfilesRead)?;
            let (p_rows, _) = self
                .core
                .scan_signal_durable(
                    &p_scope,
                    &projects,
                    Signal::ProfileChunk,
                    i64::MIN,
                    i64::MAX,
                )
                .await
                .unwrap_or_default();
            p_rows
                .iter()
                .filter_map(decode_scanned_wire_record)
                .filter_map(|w| match w.payload {
                    WirePayload::ProfileChunk(c) => Some(c.profile_id),
                    _ => None,
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        let (err_rows, _) = self
            .core
            .scan_signal_durable(&scope, &projects, Signal::Error, i64::MIN, i64::MAX)
            .await
            .unwrap_or_default();
        let org_s = org.to_string();
        let proj_s = project.to_string();
        let mut targets = Vec::new();
        for sp in &spans {
            let sid_s = sp.span_id.to_string();
            if let Some(jid) = sp.job_run_id {
                let jid_s = jid.to_string();
                let exists = self
                    .core
                    .phase5
                    .job_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&org_s, &proj_s, &jid_s)
                    .ok()
                    .flatten()
                    .is_some()
                    || self
                        .core
                        .phase5
                        .job_definitions
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains_key(&(org, project, jid));
                targets.push(serde_json::json!({
                    "span_id": sid_s,
                    "kind": "job",
                    "id": jid_s,
                    "relation": "explicit",
                    "available": exists,
                }));
            }
            if let Some(rid) = sp.replay_id {
                targets.push(serde_json::json!({
                    "span_id": sid_s,
                    "kind": "replay",
                    "id": rid.to_string(),
                    "relation": "explicit",
                    "available": can_replay && replay_ids_present.contains(&rid),
                }));
            }
            if let Some(pid) = sp.profile_id {
                targets.push(serde_json::json!({
                    "span_id": sid_s,
                    "kind": "profile",
                    "id": pid.to_string(),
                    "relation": "explicit",
                    "available": can_profile && profile_ids_present.contains(&pid),
                }));
            }
        }
        // Attach error occurrences linked to spans of this trace (with issue_id when grouped).
        let issues_in_proj = self
            .core
            .phase5
            .issue_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .list_project(&org_s, &proj_s)
            .unwrap_or_default();
        let mut occ_to_issue: BTreeMap<String, String> = BTreeMap::new();
        for iss in &issues_in_proj {
            let gid_s = iss.id.to_string();
            for occ in &iss.seen_occurrences {
                occ_to_issue.insert(occ.clone(), gid_s.clone());
            }
        }
        let span_id_set: BTreeSet<sp_model::SpanId> = spans.iter().map(|s| s.span_id).collect();
        for row in &err_rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::Error(err) = wire.payload
                && err.trace_id == Some(trace_id)
                && let Some(esid) = err.span_id
                && span_id_set.contains(&esid)
            {
                let occ_s = err.occurrence_id.to_string();
                let mut t = serde_json::json!({
                    "span_id": esid.to_string(),
                    "kind": "error",
                    "id": occ_s,
                    "relation": "explicit",
                    "available": true,
                });
                if let Some(iid) = occ_to_issue.get(&occ_s) {
                    t["issue_id"] = serde_json::Value::String(iid.clone());
                }
                targets.push(t);
            }
        }
        Ok(serde_json::json!({
            "org": org_s,
            "project": proj_s,
            "trace": trace_id.to_string(),
            "state": "ready",
            "partial": false,
            "sections": [{ "name": "trace", "state": "ready" }],
            "path": path_val,
            "targets": targets,
            "span_count": analysis.span_count,
            "trees": trees_val,
        }))
    }

    async fn profiles_view(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = extract_scoped_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::ProfilesRead)?;
        let profile_s = req
            .profile
            .as_deref()
            .or(req.id.as_deref())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let profile_id = parse_id(profile_s)?;
        // Check entity deletion fence before scanning profile chunks (`P-profiles-3`).
        {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let deleted = ctl.state().workflow().entity_deletions().values().any(|d| {
                d.org == org
                    && d.project == project
                    && d.kind == EntityKind::Profile
                    && d.entity_id == profile_id
            });
            if deleted {
                return Err(HttpFault::from(Cause::NotFound));
            }
        }
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
            .unwrap_or(1)
            .max(1);
        let (start_ns, end_ns) = parse_window_value(req.window.as_ref(), now_ns)?;
        let max_samples = req
            .max_samples
            .unwrap_or(1024)
            .clamp(1, sp_artifacts::profiles::MAX_WINDOW_SAMPLES);

        let (prof_rows, watermarks) = self
            .core
            .scan_signal_durable(&scope, &[project], Signal::ProfileChunk, i64::MIN, i64::MAX)
            .await
            .map_err(HttpFault::from)?;
        let mut chunks = Vec::new();
        for row in &prof_rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::ProfileChunk(mut pc) = wire.payload
                && pc.profile_id == profile_id
            {
                // SDK runtime_cpu chunks (Python, Node, Bun) emit sample `at_ns` on their
                // monotonic clock (`clock.mono_ns`, which may be 0 for Python offset-based chunks);
                // translate to wall_ns before window clipping.
                if pc.native_domain.is_none() {
                    let clock = &pc.clock;
                    for s in &mut pc.samples {
                        if s.at_ns >= 0 {
                            let d_mono = (i128::from(s.at_ns) - i128::from(clock.mono_ns)).abs();
                            let d_wall = (i128::from(s.at_ns) - i128::from(clock.wall_ns)).abs();
                            if d_mono < d_wall
                                && let Some(wall) =
                                    sp_artifacts::profiles::mono_to_wall(clock, s.at_ns as u64)
                            {
                                s.at_ns = wall;
                            }
                        }
                    }
                }
                chunks.push(pc);
            }
        }
        if chunks.is_empty() {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let mut wanted_cap_ids: BTreeSet<Id> = BTreeSet::new();
        for c in &chunks {
            wanted_cap_ids.insert(c.capability_id);
            for nc in &c.native_capabilities {
                wanted_cap_ids.insert(*nc);
            }
        }
        let (cap_rows, _) = self
            .core
            .scan_signal_durable(&scope, &[project], Signal::Capability, i64::MIN, i64::MAX)
            .await
            .unwrap_or_default();
        let mut capabilities = Vec::new();
        for row in &cap_rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && wanted_cap_ids.contains(&wire.id)
                && let WirePayload::Capability(c) = wire.payload
                && c.signal == Signal::ProfileChunk
            {
                capabilities.push(CapabilityRecord {
                    id: wire.id,
                    value: c,
                });
            }
        }
        let (loss_rows, _) = self
            .core
            .scan_signal_durable(&scope, &[project], Signal::Loss, i64::MIN, i64::MAX)
            .await
            .unwrap_or_default();
        let mut loss = Vec::new();
        for row in &loss_rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::Loss(l) = wire.payload
                && l.signal == Signal::ProfileChunk
            {
                loss.push(l);
            }
        }
        let page = ProfilePage {
            project,
            source: project,
            chunks,
            capabilities,
            loss,
            links: Vec::new(),
            watermarks,
            complete: true,
        };
        let cursor_key_bytes = self
            .core
            .keys
            .cursor_key()
            .map(|k| *k.as_bytes())
            .unwrap_or([0x5au8; 32]);
        let svc = ProfileService::new(
            SnapshotProfileScanner { pages: vec![page] },
            AppLiveScopeAuthorizer {
                core: self.core.clone(),
            },
            AppProfileLinkResolver,
            cursor_key_bytes,
        );
        let window = ProfileWindow {
            start_ns,
            end_ns: end_ns.max(start_ns.saturating_add(1)),
            max_samples,
            cursor: req.cursor,
            min_cursors: Vec::new(),
        };
        let view = svc
            .read(&scope, project, profile_id, &window, now_ns / 1_000_000_000)
            .map_err(HttpFault::from)?;
        let is_partial = view.completeness == "partial" || view.truncated;
        let state_str = if is_partial { "incomplete" } else { "ready" };
        let view_wire = profile_view_to_wire_json(&view);
        let mut resp = serde_json::json!({
            "org": org.to_string(),
            "project": project.to_string(),
            "profile": profile_id.to_string(),
            "state": state_str,
            "partial": is_partial,
            "sections": [{ "name": "profile", "state": state_str }],
            "view": view_wire,
            "profile_id": view.profile_id.to_string(),
            "process_id": view.process_id.to_string(),
            "project_id": view.project_id.to_string(),
            "method": view.method,
            "units": view.units,
            "frame_count": view.frames.len(),
            "stack_count": view.stacks.len(),
            "sample_count": view.samples.len(),
            "interval_count": view.intervals.len(),
            "loss_count": view.loss_count,
            "truncated": view.truncated,
            "completeness": view.completeness,
            "reasons": view.reasons,
            "next_cursor": view.next_cursor,
        });
        if is_partial {
            resp["reason"] = serde_json::Value::String("profile_partial".to_owned());
        }
        Ok(resp)
    }
}

fn safe_destination_display(kind: NotificationChannelKind, endpoint: &str) -> String {
    match kind {
        NotificationChannelKind::Webhook => {
            let stripped = endpoint
                .strip_prefix("https://")
                .or_else(|| endpoint.strip_prefix("http://"))
                .unwrap_or(endpoint);
            let authority = stripped.split(['/', '?', '#']).next().unwrap_or("");
            let host = authority.rsplit('@').next().unwrap_or(authority);
            if host.is_empty() {
                "webhook".to_owned()
            } else {
                host.to_owned()
            }
        }
        NotificationChannelKind::Smtp => {
            if let Some((_, domain)) = endpoint.split_once('@')
                && !domain.is_empty()
            {
                format!("***@{domain}")
            } else {
                "***".to_owned()
            }
        }
        NotificationChannelKind::Telegram => "Telegram".to_owned(),
    }
}

fn bounds_to_wire_json(b: &sp_artifacts::traces::Bounds) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "known": b.known,
        "min_ns": format_canonical_i64(b.min_ns),
        "max_ns": format_canonical_i64(b.max_ns),
    });
    if !b.basis.is_empty() {
        obj["basis"] = serde_json::Value::String(b.basis.clone());
    }
    obj
}

fn trace_path_to_wire_json(a: &sp_artifacts::traces::PathResult) -> serde_json::Value {
    let spans: Vec<serde_json::Value> = a
        .spans
        .iter()
        .map(|s| {
            let mut obj = serde_json::json!({
                "span_id": s.span_id,
                "parent_id": s.parent_id,
                "span_kind": s.span_kind,
                "operation": s.operation,
                "status": s.status,
                "start_wall_ns": format_canonical_i64(s.start_wall_ns),
                "end_wall_ns": s.end_wall_ns.map(format_canonical_i64),
                "duration": bounds_to_wire_json(&s.duration),
                "flags": s.flags,
                "sample_probability": s.sample_probability,
                "sample_decision": s.sample_decision,
                "links": s.links,
            });
            if let Some(ref dep) = s.dependency_alias
                && !dep.is_empty()
            {
                obj["dependency_alias"] = serde_json::Value::String(dep.clone());
            }
            if let Some(ref jid) = s.job_id {
                obj["job_id"] = serde_json::Value::String(jid.clone());
            }
            if let Some(ref rid) = s.replay_id {
                obj["replay_id"] = serde_json::Value::String(rid.clone());
            }
            if let Some(ref pid) = s.profile_id {
                obj["profile_id"] = serde_json::Value::String(pid.clone());
            }
            if let Some(rw) = s.reported_wall_ns {
                obj["reported_wall_ns"] = serde_json::Value::String(format_canonical_i64(rw));
            }
            obj
        })
        .collect();
    let trees: Vec<serde_json::Value> = a
        .trees
        .iter()
        .map(|t| {
            let segs: Vec<serde_json::Value> = t
                .segments
                .iter()
                .map(|g| {
                    serde_json::json!({
                        "span_id": g.span_id,
                        "depth": g.depth,
                        "self": bounds_to_wire_json(&g.self_time),
                        "ambiguous": g.ambiguous,
                        "parallel_siblings_off_path": g.parallel_siblings_off_path,
                        "async_children_off_path": g.async_children_off_path,
                    })
                })
                .collect();
            serde_json::json!({
                "root_span_id": t.root_span_id,
                "orphan": t.orphan,
                "duration": bounds_to_wire_json(&t.duration),
                "segments": segs,
            })
        })
        .collect();
    let clock_issues: Vec<serde_json::Value> = a
        .clock_issues
        .iter()
        .map(|c| {
            serde_json::json!({
                "span_id": c.span_id,
                "parent_id": c.parent_id,
                "kind": c.kind,
                "certain": c.certain,
                "cross_domain": c.cross_domain,
                "uncertainty_ns": format_canonical_i64(c.uncertainty_ns),
            })
        })
        .collect();
    let late_spans: Vec<serde_json::Value> = a
        .late_spans
        .iter()
        .map(|l| {
            serde_json::json!({
                "span_id": l.span_id,
                "ended_wall_ns": format_canonical_i64(l.ended_wall_ns),
                "reported_wall_ns": format_canonical_i64(l.reported_wall_ns),
                "late_by_ns": format_canonical_i64(l.late_by_ns),
            })
        })
        .collect();
    let producer_gaps: Vec<serde_json::Value> = a
        .producer_gaps
        .iter()
        .map(|g| {
            serde_json::json!({
                "source": g.source,
                "producer": g.producer,
                "start_ns": format_canonical_i64(g.start_ns),
                "end_ns": format_canonical_i64(g.end_ns),
                "reason": g.reason.to_ascii_lowercase(),
                "count": format_canonical_u64(g.count),
            })
        })
        .collect();
    serde_json::json!({
        "trace_id": a.trace_id,
        "span_count": a.span_count,
        "spans": spans,
        "trees": trees,
        "observed": bounds_to_wire_json(&a.observed),
        "edges": a.edges,
        "clock_issues": clock_issues,
        "unlike_clock_domains": a.unlike_clock_domains,
        "max_uncertainty_ns": format_canonical_i64(a.max_uncertainty_ns),
        "sampling": a.sampling,
        "late_spans": late_spans,
        "producer_gaps": producer_gaps,
        "complete": a.complete,
        "reasons": a.reasons,
    })
}

fn incident_to_wire_json(st: &IncidentState) -> serde_json::Value {
    incident_to_wire_json_with_meta(st, &[], &BTreeMap::new())
}

fn incident_to_wire_json_full(
    st: &IncidentState,
    deliveries: &[OutboxDeliveryMeta],
    action_reasons: &BTreeMap<(String, String, String, u64), String>,
    ext_events: &[crate::phase5::IncidentExternalEvent],
) -> serde_json::Value {
    let mut view = incident_to_wire_json_with_meta(st, deliveries, action_reasons);
    if ext_events.is_empty() {
        return view;
    }
    let ext_count = ext_events.len() as u64;
    let total_version = st.version.saturating_add(ext_count);
    if let Some(base_tl) = view.get("timeline").and_then(serde_json::Value::as_array) {
        let mut merged: Vec<serde_json::Value> =
            Vec::with_capacity(base_tl.len() + ext_events.len());
        let mut ext_used = vec![false; ext_events.len()];
        let push_ext = |out: &mut Vec<serde_json::Value>,
                        ev: &crate::phase5::IncidentExternalEvent,
                        ver: u64| {
            let mut ext_obj = serde_json::json!({
                "provider": ev.provider,
                "kind": ev.kind,
            });
            if let Some(ref r) = ev.result {
                ext_obj["result"] = serde_json::Value::String(r.clone());
            }
            if let Some(ref pr) = ev.project {
                ext_obj["project"] = serde_json::Value::String(pr.clone());
            }
            if let Some(iid) = ev.iid {
                ext_obj["iid"] = serde_json::Value::String(format_canonical_u64(iid));
            }
            if let Some(ref u) = ev.url {
                ext_obj["url"] = serde_json::Value::String(u.clone());
            }
            if let Some(ref c) = ev.code {
                ext_obj["code"] = serde_json::Value::String(c.clone());
            }
            out.push(serde_json::json!({
                "version": format_canonical_u64(ver),
                "type": ev.kind,
                "origin": "human",
                "actor": ev.actor,
                "at": format_canonical_u64(u64::try_from(ev.at_ns).unwrap_or(0)),
                "external": ext_obj,
            }));
        };
        let mut next_ver = 0u64;
        for (idx, item) in base_tl.iter().enumerate() {
            let book_ver = st
                .timeline
                .get(idx)
                .map_or((idx as u64).saturating_add(1), |t| t.version);
            let mut cloned = item.clone();
            next_ver = next_ver.saturating_add(1);
            cloned["version"] = serde_json::Value::String(format_canonical_u64(next_ver));
            merged.push(cloned);
            for (ei, ev) in ext_events.iter().enumerate() {
                if !ext_used[ei] && ev.after_book_version > 0 && ev.after_book_version == book_ver {
                    ext_used[ei] = true;
                    next_ver = next_ver.saturating_add(1);
                    push_ext(&mut merged, ev, next_ver);
                }
            }
        }
        for (ei, ev) in ext_events.iter().enumerate() {
            if !ext_used[ei] {
                next_ver = next_ver.saturating_add(1);
                push_ext(&mut merged, ev, next_ver);
            }
        }
        view["timeline"] = serde_json::Value::Array(merged);
    }
    view["version"] = serde_json::Value::String(format_canonical_u64(total_version));
    view
}

fn incident_to_wire_json_with_meta(
    st: &IncidentState,
    deliveries: &[OutboxDeliveryMeta],
    action_reasons: &BTreeMap<(String, String, String, u64), String>,
) -> serde_json::Value {
    let timeline_json: Vec<serde_json::Value> = st
        .timeline
        .iter()
        .map(|t| {
            let at_s = format_canonical_u64(u64::try_from(t.at_ns).unwrap_or(0));
            let origin_s = match t.action.origin {
                ActionOrigin::Human => "human",
                ActionOrigin::System => "system",
            };
            let type_s = match &t.action.kind {
                IncidentActionKind::Open { .. } => "open",
                IncidentActionKind::Impact { .. } => "impact",
                IncidentActionKind::Ack => "ack",
                IncidentActionKind::Assign { .. } => "assign",
                IncidentActionKind::Resolve { .. } => "resolve",
                IncidentActionKind::Reopen { .. } => "reopen",
                IncidentActionKind::Retire { .. } => "retire",
                IncidentActionKind::Snooze { .. } => "snooze",
                IncidentActionKind::Unsnooze { .. } => "unsnooze",
                IncidentActionKind::Maintenance { .. } => "maintenance",
                IncidentActionKind::MaintenanceEnd { .. } => "maintenance_end",
                IncidentActionKind::AddNote { .. } => "note",
                IncidentActionKind::SetTitle { .. } => "title",
                IncidentActionKind::Link { .. } => "link",
                _ => "update",
            };
            let mut entry = serde_json::json!({
                "version": format_canonical_u64(t.version),
                "at": at_s,
                "at_ns": format_canonical_i64(t.at_ns),
                "type": type_s,
                "command_id": t.action.command_id,
                "actor": t.action.actor,
                "origin": origin_s,
                "action": t.action.kind,
            });
            match &t.action.kind {
                IncidentActionKind::AddNote { note } => {
                    entry["note"] = serde_json::Value::String(note.clone());
                }
                IncidentActionKind::SetTitle { title } => {
                    entry["title"] = serde_json::Value::String(title.clone());
                }
                IncidentActionKind::Snooze { reason, .. }
                | IncidentActionKind::Unsnooze { reason }
                | IncidentActionKind::Maintenance { reason, .. }
                | IncidentActionKind::MaintenanceEnd { reason }
                | IncidentActionKind::Resolve { reason }
                | IncidentActionKind::Reopen { reason }
                | IncidentActionKind::Retire { reason }
                    if !reason.is_empty() =>
                {
                    entry["reason"] = serde_json::Value::String(reason.clone());
                }
                _ => {}
            }
            if entry.get("reason").is_none()
                && let Some(r) = action_reasons.get(&(
                    st.org_id.clone(),
                    st.project_id.clone(),
                    st.id.clone(),
                    t.version,
                ))
                && !r.is_empty()
            {
                entry["reason"] = serde_json::Value::String(r.clone());
            }
            entry
        })
        .collect();
    let status_s = match st.human_status {
        HumanStatus::Resolved | HumanStatus::Retired => "resolved",
        HumanStatus::Open | HumanStatus::Acknowledged => "open",
    };
    let sev_s = match st.severity {
        ImpactSeverity::Minor => "minor",
        ImpactSeverity::Major => "major",
        ImpactSeverity::Critical => "critical",
    };
    let cond_state_s = match st.condition_state {
        ConditionState::Firing => "firing",
        ConditionState::Recovered => "recovered",
        ConditionState::Unknown => "unknown",
    };
    let fresh_s = match st.freshness {
        ConditionFreshness::Fresh => "fresh",
        ConditionFreshness::Stale => "stale",
        ConditionFreshness::Unknown => "unknown",
    };
    let last_act_ns = st
        .timeline
        .last()
        .map_or(1u64, |t| u64::try_from(t.at_ns).unwrap_or(1));
    let cond_id = st
        .links
        .iter()
        .find(|l| l.kind == LinkKind::Condition)
        .map(|l| l.id.as_str())
        .filter(|s| s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(&st.id);
    let (delivery_obj, urgency_obj, digest_obj, unread_obj) = if !deliveries.is_empty() {
        let mut counts = serde_json::Map::new();
        let mut entries_arr = Vec::with_capacity(deliveries.len());
        let mut has_failed = false;
        let mut has_uncertain = false;
        let mut has_pending = false;
        let mut has_accepted = false;
        for d in deliveries {
            match d.status.as_str() {
                "failed" => has_failed = true,
                "uncertain" => has_uncertain = true,
                "accepted" => has_accepted = true,
                _ => has_pending = true,
            }
            let cur = counts
                .get(&d.status)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            counts.insert(d.status.clone(), serde_json::json!(cur + 1));
            let mut de = serde_json::json!({
                "id": d.delivery_id.to_string(),
                "kind": d.kind,
                "route": d.route,
                "phase": d.phase,
                "status": d.status,
                "attempts": d.attempts,
                "eligible_at": format_canonical_i64(d.eligible_at_ns.max(1)),
            });
            if let Some(ref lo) = d.last_outcome {
                de["last_outcome"] = serde_json::Value::String(lo.clone());
            }
            if let Some(ref lc) = d.last_code {
                de["last_code"] = serde_json::Value::String(lc.clone());
            }
            if let Some(la) = d.last_at_ns {
                de["last_at"] = serde_json::Value::String(format_canonical_i64(la.max(1)));
            }
            entries_arr.push(de);
        }
        let attention = if has_failed {
            "failed"
        } else if has_uncertain {
            "uncertain"
        } else if has_pending {
            "pending"
        } else if has_accepted {
            "accepted"
        } else {
            "none"
        };
        (
            serde_json::json!({
                "state": "ready",
                "entries": entries_arr,
                "counts": serde_json::Value::Object(counts),
                "attention": attention,
            }),
            serde_json::json!({ "state": "ready", "tier": "urgent" }),
            serde_json::json!({ "state": "ready", "pending": true, "next_at": "0", "sent": 0 }),
            serde_json::json!({
                "state": "ready",
                "changed": true,
                "queue_revision": format_canonical_u64(st.version),
                "seen_revision": "0",
            }),
        )
    } else {
        (
            serde_json::json!({ "state": "empty", "reason": "no_delivery_created" }),
            serde_json::json!({ "state": "empty", "reason": "no_notification_policy_state" }),
            serde_json::json!({ "state": "empty", "reason": "no_digest_recipient" }),
            serde_json::json!({ "state": "empty", "reason": "no_notification_policy_state" }),
        )
    };
    let ack_current = st
        .ack
        .as_ref()
        .is_some_and(|a| a.acked_impact_revision == st.impact_revision);
    let reminders_paused = ack_current || st.snooze.is_some() || st.maintenance.is_some();
    let mut obj = serde_json::json!({
        "id": st.id,
        "incident_id": st.id,
        "org": st.org_id,
        "project": st.project_id,
        "project_id": st.project_id,
        "status": status_s,
        "human_status": st.human_status,
        "condition_state": st.condition_state,
        "freshness": st.freshness,
        "severity": sev_s,
        "source_firing": st.condition_state == ConditionState::Firing,
        "observed_impacts": st.impact_revision.max(1),
        "last_activity": format_canonical_u64(last_act_ns),
        "version": format_canonical_u64(st.version),
        "impact_revision": format_canonical_u64(st.impact_revision),
        "ack_revision": format_canonical_u64(st.ack_revision),
        "condition": {
            "id": cond_id,
            "state": cond_state_s,
            "freshness": fresh_s,
            "observed_at": format_canonical_u64(last_act_ns),
        },
        "notification": {
            "reminders_paused": reminders_paused,
            "worse_impact_eligible": true,
            "urgency": urgency_obj,
            "delivery": delivery_obj,
            "digest": digest_obj,
            "unread_change": unread_obj,
        },
        "links": st.links,
        "notes": st.notes,
        "external_links": st.external_links,
        "counted_late_commands": st.counted_late_commands,
        "timeline": timeline_json,
    });
    if !st.title.is_empty() {
        obj["title"] = serde_json::Value::String(st.title.clone());
    }
    if let Some(ref o) = st.owner
        && o.len() == 32
        && o.chars().all(|c| c.is_ascii_hexdigit())
    {
        obj["owner"] = serde_json::Value::String(o.clone());
    }
    if let Some(ref ack) = st.ack {
        obj["ack"] = serde_json::json!({
            "actor": ack.actor,
            "at": format_canonical_u64(u64::try_from(ack.at_ns).unwrap_or(0)),
            "at_ns": format_canonical_i64(ack.at_ns),
            "current": ack.acked_impact_revision == st.impact_revision,
        });
    }
    if let Some(ref sn) = st.snooze {
        obj["snooze"] = serde_json::json!({
            "from": format_canonical_u64(u64::try_from(sn.started_at_ns).unwrap_or(0)),
            "until": format_canonical_u64(u64::try_from(sn.until_ns).unwrap_or(0)),
            "active": true,
            "reason": sn.reason,
            "actor": sn.actor,
        });
    }
    if let Some(ref mn) = st.maintenance {
        obj["maintenance"] = serde_json::json!({
            "from": format_canonical_u64(u64::try_from(mn.started_at_ns).unwrap_or(0)),
            "until": format_canonical_u64(u64::try_from(mn.until_ns).unwrap_or(0)),
            "active": true,
            "reason": mn.reason,
            "actor": mn.actor,
        });
    }
    obj
}

fn parse_signal_str(s: &str) -> Result<Signal, HttpFault> {
    match s {
        "metric" | "metrics" => Ok(Signal::Metric),
        "log" | "logs" => Ok(Signal::Log),
        "span" | "spans" | "trace" | "traces" => Ok(Signal::Span),
        "error" | "errors" => Ok(Signal::Error),
        "job" | "jobs" | "job_attempt" => Ok(Signal::JobAttempt),
        "replay" | "replays" | "replay_chunk" => Ok(Signal::ReplayChunk),
        "profile" | "profiles" | "profile_chunk" => Ok(Signal::ProfileChunk),
        "capability" | "capabilities" => Ok(Signal::Capability),
        "loss" => Ok(Signal::Loss),
        "condition" | "conditions" => Ok(Signal::Condition),
        _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
    }
}

fn extract_scoped_org_project(req: &ScopedEntityRequest) -> Result<(Id, Option<Id>), HttpFault> {
    let org = parse_id(&req.org)?;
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

fn parse_window_ns(
    start_s: Option<&str>,
    end_s: Option<&str>,
    now_ns: i64,
) -> Result<(i64, i64), HttpFault> {
    let end_ns = match end_s.filter(|s| !s.is_empty()) {
        Some(s) => parse_canonical_i64(s)
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?,
        None => now_ns.saturating_add(60_000_000_000),
    };
    let start_ns = match start_s.filter(|s| !s.is_empty()) {
        Some(s) => parse_canonical_i64(s)
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?,
        None => 0,
    };
    if end_ns < start_ns {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    Ok((start_ns, end_ns))
}

fn parse_window_value(
    window: Option<&serde_json::Value>,
    now_ns: i64,
) -> Result<(i64, i64), HttpFault> {
    let Some(w) = window else {
        return Ok((0, now_ns.saturating_add(60_000_000_000)));
    };
    let start_s = w
        .get("start_ns")
        .or_else(|| w.get("start"))
        .and_then(serde_json::Value::as_str);
    let end_s = w
        .get("end_ns")
        .or_else(|| w.get("end"))
        .and_then(serde_json::Value::as_str);
    parse_window_ns(start_s, end_s, now_ns)
}

impl<D> WorkflowBackend for AppWorkflowBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn investigate<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: InvestigateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org)?;
            let req_proj = req
                .projects
                .first()
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .map(parse_id)
                .transpose()?;
            let projects = caller_visible_projects(
                &self.core,
                caller,
                org,
                req_proj,
                Permission::TelemetryRead,
            )?;
            let org_s = org.to_string();
            let mut incidents = Vec::new();
            let mut issues = Vec::new();
            let mut jobs = Vec::new();
            {
                let ib = self
                    .core
                    .phase5
                    .incident_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let isb = self
                    .core
                    .phase5
                    .issue_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let jb = self
                    .core
                    .phase5
                    .job_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for &p in &projects {
                    let ps = p.to_string();
                    for inc in ib.list_incidents(&org_s, &ps) {
                        incidents.push(incident_to_wire_json(inc));
                    }
                    if let Ok(list) = isb.list_project(&org_s, &ps) {
                        for iss in list {
                            issues.push(serde_json::json!({
                                "id": iss.id,
                                "project": iss.project_id,
                                "exception_class": iss.exception_class,
                                "workflow": iss.workflow,
                                "version": format_canonical_u64(iss.version),
                                "occurrences": iss.seen_occurrences.len(),
                                "last_seen_ns": format_canonical_i64(iss.last_seen_ns),
                            }));
                        }
                    }
                    if let Ok(jlist) = jb.list_project(&org_s, &ps) {
                        for j in jlist {
                            jobs.push(serde_json::json!({
                                "job_id": j.job_id,
                                "project": ps,
                                "health": j.current_health,
                                "runs": j.runs.len(),
                                "historical_failures": j.historical_failures,
                            }));
                        }
                    }
                }
            }
            let releases: Vec<serde_json::Value> = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let proj_set: BTreeSet<Id> = projects.iter().copied().collect();
                ctl.state()
                    .workflow()
                    .releases()
                    .values()
                    .filter(|r| r.org == org && proj_set.contains(&r.project))
                    .map(|r| {
                        serde_json::json!({
                            "id": r.release_id.to_string(),
                            "project": r.project.to_string(),
                            "version": r.version_label,
                            "commit_sha": r.commit_sha,
                            "parents": r.parent_releases.iter().map(Id::to_string).collect::<Vec<_>>(),
                        })
                    })
                    .collect()
            };
            let mut services_list: Vec<serde_json::Value> = Vec::new();
            let proj_evidence: Vec<serde_json::Value> = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let reg = ctl.state().registry();
                let instances = ctl.state().instances();
                type SvcSets = (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>);
                let mut svc_map: BTreeMap<(String, String), SvcSets> = BTreeMap::new();
                let out_proj = projects
                    .iter()
                    .map(|&p| {
                        let ps = p.to_string();
                        let srcs: Vec<serde_json::Value> = reg
                            .sources()
                            .values()
                            .filter(|s| s.org == org && s.project == p && !s.revoked)
                            .map(|s| {
                                let tp = reg.typed_policy(s.org, s.project, s.source);
                                let kinds: Vec<&str> = tp
                                    .map(|pol| pol.allowed_signals.iter().map(|sig| sig.as_str()).collect())
                                    .unwrap_or_default();
                                let replay = tp.is_some_and(|pol| {
                                    pol.allowed_signals.contains(&Signal::ReplayChunk)
                                });
                                if req.kind == "service"
                                    && let Some(parsed) =
                                        crate::backends::load_source_resources(instances, s.source)
                                {
                                    for svc_id in &parsed.service_ids {
                                        if svc_id.parse::<Id>().is_ok() {
                                            let entry = svc_map
                                                .entry((ps.clone(), svc_id.clone()))
                                                .or_default();
                                            entry.0.insert(s.source.to_string());
                                            for env in &parsed.environment_ids {
                                                if env.parse::<Id>().is_ok() {
                                                    entry.1.insert(env.clone());
                                                }
                                            }
                                            for bld in &parsed.build_ids {
                                                if bld.parse::<Id>().is_ok() {
                                                    entry.2.insert(bld.clone());
                                                }
                                            }
                                        }
                                    }
                                }
                                serde_json::json!({
                                    "id": s.source.to_string(),
                                    "project": s.project.to_string(),
                                    "class": if s.class == sp_control::registry::SourceClassPolicy::RestrictedRaw { "restricted_raw" } else { "structured" },
                                    "kinds": kinds,
                                    "replay": replay,
                                    "policy_revision": format_canonical_u64(s.active_policy_revision.max(1)),
                                    "state": "active",
                                })
                            })
                            .collect();
                        serde_json::json!({
                            "project_id": ps,
                            "sources": srcs,
                        })
                    })
                    .collect();
                if req.kind == "service" {
                    for ((ps, svc_id), (srcs, envs, blds)) in svc_map {
                        if let Some(ref want_target) = req.target_id
                            && !want_target.is_empty()
                            && want_target != &svc_id
                        {
                            continue;
                        }
                        if let Some(ref want_env) = req.environment
                            && !want_env.is_empty()
                            && !envs.contains(want_env)
                        {
                            continue;
                        }
                        services_list.push(serde_json::json!({
                            "id": svc_id,
                            "project_id": ps,
                            "sources": srcs.into_iter().collect::<Vec<_>>(),
                            "environments": envs.into_iter().collect::<Vec<_>>(),
                            "builds": blds.into_iter().collect::<Vec<_>>(),
                            "dependencies": [],
                        }));
                    }
                }
                out_proj
            };
            let has_data = !incidents.is_empty()
                || !issues.is_empty()
                || !jobs.is_empty()
                || !releases.is_empty()
                || !services_list.is_empty();
            let view_state = if has_data { "ready" } else { "empty" };
            let mut resp = serde_json::json!({
                "kind": req.kind,
                "org": org_s,
                "state": view_state,
                "projects": proj_evidence,
                "sections": [{ "name": req.kind, "state": view_state }],
                "metric_names": [],
                "more": false,
                "completeness": "complete",
                "incidents": incidents,
                "issues": issues,
                "jobs": jobs,
                "releases": releases,
            });
            if req.kind == "service" {
                if req.target_id.as_deref().is_some_and(|t| !t.is_empty())
                    && services_list.is_empty()
                {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                let ib = self
                    .core
                    .phase5
                    .incident_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut target_health: Option<serde_json::Value> = None;
                for svc_val in &mut services_list {
                    let svc_id = svc_val
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let ps = svc_val
                        .get("project_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let linked_open: Vec<serde_json::Value> = ib
                        .list_incidents(&org_s, &ps)
                        .into_iter()
                        .filter(|inc| {
                            !matches!(
                                inc.human_status,
                                HumanStatus::Resolved | HumanStatus::Retired
                            ) && inc
                                .links
                                .iter()
                                .any(|l| l.kind == LinkKind::Service && l.id == svc_id)
                        })
                        .map(|inc| {
                            let sev_s = match inc.severity {
                                ImpactSeverity::Critical => "critical",
                                ImpactSeverity::Major => "major",
                                ImpactSeverity::Minor => "minor",
                            };
                            serde_json::json!({
                                "project_id": inc.project_id,
                                "incident_id": inc.id,
                                "severity": sev_s,
                            })
                        })
                        .collect();
                    let h_status = if !linked_open.is_empty() {
                        "failing"
                    } else {
                        "healthy"
                    };
                    let h_obj = serde_json::json!({
                        "status": h_status,
                        "incidents": linked_open,
                        "conditions": [],
                        "truncated": false,
                    });
                    svc_val["health"] = h_obj.clone();
                    if req.target_id.as_deref() == Some(svc_id.as_str()) {
                        target_health = Some(h_obj);
                    }
                }
                resp["services"] = serde_json::Value::Array(services_list);
                if let Some(th) = target_health {
                    resp["health"] = th;
                    resp["sections"] = serde_json::json!([
                        { "name": "identity", "state": "ready" },
                        { "name": "health", "state": "ready" },
                        { "name": "telemetry", "state": "not_available" },
                    ]);
                } else {
                    let total_sources: usize = resp["projects"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|p| {
                                    p.get("sources").and_then(serde_json::Value::as_array)
                                })
                                .map(Vec::len)
                                .sum()
                        })
                        .unwrap_or(0);
                    let ev_state = if total_sources > 0 { "ready" } else { "empty" };
                    resp["sections"] = serde_json::json!([
                        { "name": "evidence", "state": ev_state },
                        { "name": "telemetry", "state": "empty" },
                        { "name": "health", "state": "not_available", "reason": "service_not_selected" },
                        { "name": "dependencies", "state": "not_available", "reason": "service_not_selected" },
                        { "name": "releases", "state": "not_available", "reason": "service_not_selected" },
                    ]);
                    if total_sources > 0 {
                        resp["state"] = serde_json::Value::String("incomplete".to_owned());
                        resp["reason"] = serde_json::Value::String("sections_absent".to_owned());
                    }
                }
            }
            if req.kind == "trace"
                && let Some(ref target_s) = req.target_id
                && !target_s.is_empty()
            {
                let target_trace_id = parse_id(target_s)?;
                let mut found_proj: Option<Id> = None;
                for &p in &projects {
                    let scope = match authorize_caller_scope(
                        &self.core,
                        caller,
                        org,
                        p,
                        Permission::TelemetryRead,
                    ) {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    if let Ok((rows, _)) = self
                        .core
                        .scan_signal_durable(&scope, &[p], Signal::Span, i64::MIN, i64::MAX)
                        .await
                    {
                        for row in &rows {
                            if let Some(wire) = decode_scanned_wire_record(row)
                                && let sp_model::WirePayload::Span(sp) = wire.payload
                                && sp.trace_id == target_trace_id
                            {
                                found_proj = Some(p);
                                break;
                            }
                        }
                    }
                    if found_proj.is_some() {
                        break;
                    }
                }
                let Some(fp) = found_proj else {
                    return Err(HttpFault::from(Cause::NotFound));
                };
                resp["state"] = serde_json::Value::String("incomplete".to_owned());
                resp["reason"] = serde_json::Value::String("sections_absent".to_owned());
                resp["link"] = serde_json::json!({
                    "kind": "trace",
                    "project_id": fp.to_string(),
                    "id": target_s,
                    "available": true,
                });
                resp["sections"] = serde_json::json!([
                    { "name": "link", "state": "ready" },
                    { "name": "content", "state": "not_available", "reason": "view_not_built" },
                ]);
            }
            if let Some(w) = req.window {
                resp["window"] = w;
            }
            Ok(resp)
        })
    }

    fn action<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ActionRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org)?;
            let project = parse_id(&req.project_id)?;
            let perm = if req.entity_kind == "issue" {
                Permission::IssuesWrite
            } else {
                Permission::IncidentsWrite
            };
            if !caller_is_org_admin(&self.core, caller, org) {
                let _scope = authorize_caller_scope(&self.core, caller, org, project, perm)?;
            }
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
                .unwrap_or(1)
                .max(1);
            let command_id = if req.command_id.trim().is_empty() {
                ctx.request_id.to_string()
            } else {
                req.command_id.clone()
            };
            let expected_version = parse_canonical_u64(&req.expected_version)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let target_id = parse_id(&req.target_id)?;
            let org_s = org.to_string();
            let proj_s = project.to_string();
            let tid_s = target_id.to_string();
            let actor_s = caller.principal.to_string();
            let reason_str = if !req.reason.trim().is_empty() {
                req.reason.clone()
            } else {
                req.payload
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned()
            };

            if req.entity_kind == "issue" || req.kind.starts_with("issue_") {
                let kind_name = req.kind.strip_prefix("issue_").unwrap_or(req.kind.as_str());
                let issue_kind = match kind_name {
                    "resolve" => {
                        let fixed_frontier_payload: Vec<String> = req
                            .payload
                            .get("fixed_frontier")
                            .or_else(|| req.payload.get("fixed_descendants"))
                            .and_then(serde_json::Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let fixed_desc = if !req.fixed_descendants.is_empty() {
                            req.fixed_descendants.clone()
                        } else {
                            fixed_frontier_payload
                        };
                        let res_frontier = if !req.resolution_frontier.is_empty() {
                            req.resolution_frontier.clone()
                        } else if !fixed_desc.is_empty() {
                            fixed_desc.clone()
                        } else {
                            req.payload
                                .get("resolution_frontier")
                                .and_then(serde_json::Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(str::to_owned))
                                        .collect()
                                })
                                .unwrap_or_default()
                        };
                        IssueActionKind::Resolve {
                            resolution_frontier: res_frontier,
                            fixed_descendants: fixed_desc,
                            reason: reason_str.clone(),
                        }
                    }
                    "ignore" => IssueActionKind::Ignore {
                        reason: reason_str.clone(),
                    },
                    "unignore" | "reopen" => IssueActionKind::Reopen {
                        reason: reason_str.clone(),
                    },
                    "assign" => {
                        let raw_owner = req
                            .owner
                            .clone()
                            .or_else(|| {
                                req.payload
                                    .get("owner")
                                    .and_then(serde_json::Value::as_str)
                                    .map(str::to_owned)
                            })
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty());
                        if let Some(ref owner_s) = raw_owner {
                            let owner_uid = parse_id(owner_s)?;
                            let is_member = {
                                let ctl = self
                                    .core
                                    .control
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                ctl.state()
                                    .registry()
                                    .membership(org, owner_uid)
                                    .is_some_and(|m| m.active)
                            };
                            if !is_member {
                                return Err(HttpFault::BadRequest("issue_owner_unknown"));
                            }
                        }
                        IssueActionKind::AssignOwner { owner: raw_owner }
                    }
                    "unassign" => IssueActionKind::AssignOwner { owner: None },
                    _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
                };
                let act = IssueAction {
                    command_id: command_id.clone(),
                    expected_version,
                    actor: actor_s,
                    kind: issue_kind,
                };
                let (next_issue, was_replay) = {
                    let mut book = self
                        .core
                        .phase5
                        .issue_book
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let cur = book
                        .get(&org_s, &proj_s, &tid_s)
                        .map_err(workflow_err_to_http)?
                        .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
                    let is_idempotent_replay = cur
                        .commands
                        .iter()
                        .any(|c| c.action.command_id == act.command_id);
                    if !is_idempotent_replay {
                        if act.expected_version != cur.version {
                            return Err(HttpFault::VersionConflict {
                                detail: "issue_version_conflict",
                                current_version: cur.version,
                            });
                        }
                        let state_ok = match kind_name {
                            "ignore" => cur.workflow == IssueWorkflow::Open,
                            "unignore" => cur.workflow == IssueWorkflow::Ignored,
                            "resolve" => cur.workflow == IssueWorkflow::Open,
                            "reopen" => cur.workflow == IssueWorkflow::Resolved,
                            _ => true,
                        };
                        if !state_ok {
                            return Err(HttpFault::VersionConflict {
                                detail: "issue_state_conflict",
                                current_version: cur.version,
                            });
                        }
                    }
                    let next =
                        apply_issue_action(&cur, act, now_ns).map_err(workflow_err_to_http)?;
                    book.put(&next).map_err(workflow_err_to_http)?;
                    (next, is_idempotent_replay)
                };
                if !was_replay {
                    match kind_name {
                        "resolve" => crate::phase5::enqueue_event_for_org(
                            &self.core,
                            org,
                            project,
                            "issue.resolved",
                            "issue",
                            target_id,
                            None,
                        ),
                        "reopen" => crate::phase5::enqueue_event_for_org(
                            &self.core,
                            org,
                            project,
                            "issue.reopened",
                            "issue",
                            target_id,
                            None,
                        ),
                        _ => {}
                    }
                }
                let _ =
                    self.core
                        .phase5
                        .state_store
                        .save_issue(org, project, target_id, &next_issue);
                let ledger_action = match kind_name {
                    "resolve" => LedgerIssueActionKind::Resolve,
                    "ignore" => LedgerIssueActionKind::Ignore,
                    "unignore" | "reopen" => LedgerIssueActionKind::Reopen,
                    "assign" => LedgerIssueActionKind::Assign,
                    _ => LedgerIssueActionKind::Unassign,
                };
                let cmd_id = command_id
                    .parse::<Id>()
                    .unwrap_or_else(|_| OsRng.random_id());
                let _ = self.core.commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::ApplyIssueCmd {
                        org,
                        project,
                        group_id: target_id,
                        cmd_id,
                        actor: caller.principal,
                        action: ledger_action,
                        new_owner: next_issue.owner.as_deref().and_then(|o| o.parse().ok()),
                        resolved_in_release: next_issue
                            .resolution_frontier
                            .first()
                            .and_then(|r| r.parse().ok()),
                        payload_digest: sp_model::sha256(command_id.as_bytes()),
                    },
                );
                let wf_str = match next_issue.workflow {
                    IssueWorkflow::Open => "open",
                    IssueWorkflow::Resolved => "resolved",
                    IssueWorkflow::Ignored => "ignored",
                };
                let mut issue_obj = serde_json::json!({
                    "id": next_issue.id,
                    "workflow": wf_str,
                    "revision": format_canonical_u64(next_issue.version),
                    "grouping_version": next_issue.grouping_version,
                    "fixed_descendants": next_issue.fixed_descendants,
                    "migration_links": [],
                });
                if let Some(rt) = next_issue.resolution_time_ns {
                    issue_obj["resolution_time_ns"] =
                        serde_json::Value::String(format_canonical_i64(rt));
                }
                return Ok(serde_json::json!({
                    "ok": true,
                    "state": "committed",
                    "entity_kind": "issue",
                    "kind": req.kind,
                    "target_id": tid_s,
                    "revision": format_canonical_u64(next_issue.version),
                    "id": next_issue.id,
                    "workflow": wf_str,
                    "owner": next_issue.owner,
                    "version": format_canonical_u64(next_issue.version),
                    "issue": issue_obj,
                }));
            }

            let action_kind = match req.kind.as_str() {
                "open" => {
                    let sev_str = req
                        .payload
                        .get("severity")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("error");
                    let title = req
                        .payload
                        .get("title")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            if !reason_str.is_empty() {
                                Some(reason_str.clone())
                            } else {
                                Some(format!("Incident {tid_s}"))
                            }
                        });
                    let cond_id = req
                        .payload
                        .get("condition_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(&tid_s)
                        .to_owned();
                    let episode_id = req
                        .payload
                        .get("episode_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(&command_id)
                        .to_owned();
                    IncidentActionKind::Open {
                        impact: ImpactSnapshot {
                            condition_id: cond_id,
                            episode_id,
                            severity: map_condition_severity(sev_str),
                            condition_state: ConditionState::Firing,
                            freshness: ConditionFreshness::Fresh,
                            source_epoch: 1,
                            source_seq: 1,
                        },
                        title,
                    }
                }
                "impact" => {
                    let imp_obj = req.payload.get("impact").unwrap_or(&req.payload);
                    let sev_str = imp_obj
                        .get("severity")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("major");
                    let state_str = imp_obj
                        .get("state")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("firing");
                    let fresh_str = imp_obj
                        .get("freshness")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("fresh");
                    let cond_state = match state_str {
                        "recovered" => ConditionState::Recovered,
                        "unknown" => ConditionState::Unknown,
                        _ => ConditionState::Firing,
                    };
                    let freshness = match fresh_str {
                        "stale" => ConditionFreshness::Stale,
                        "unknown" => ConditionFreshness::Unknown,
                        _ => ConditionFreshness::Fresh,
                    };
                    let cond_id = imp_obj
                        .get("condition")
                        .or_else(|| imp_obj.get("condition_id"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&tid_s)
                        .to_owned();
                    let episode_id = imp_obj
                        .get("episode")
                        .or_else(|| imp_obj.get("episode_id"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&command_id)
                        .to_owned();
                    let (src_epoch, src_seq) = {
                        let book = self
                            .core
                            .phase5
                            .incident_book
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        book.get_incident(&org_s, &proj_s, &tid_s)
                            .map_or((1, 2), |st| {
                                (
                                    st.last_source_epoch.max(1),
                                    st.last_source_seq.saturating_add(1).max(2),
                                )
                            })
                    };
                    IncidentActionKind::Impact {
                        impact: ImpactSnapshot {
                            condition_id: cond_id,
                            episode_id,
                            severity: map_condition_severity(sev_str),
                            condition_state: cond_state,
                            freshness,
                            source_epoch: src_epoch,
                            source_seq: src_seq,
                        },
                    }
                }
                "ack" | "acknowledge" => IncidentActionKind::Ack,
                "assign" => IncidentActionKind::Assign {
                    owner: req.owner.clone().or_else(|| {
                        req.payload
                            .get("owner")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    }),
                },
                "resolve" => IncidentActionKind::Resolve {
                    reason: reason_str.clone(),
                },
                "reopen" => IncidentActionKind::Reopen {
                    reason: reason_str.clone(),
                },
                "retire" => IncidentActionKind::Retire {
                    reason: reason_str.clone(),
                },
                "snooze" => {
                    let until_s = req
                        .until_ns
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("until_ns")
                                .or_else(|| req.payload.get("until"))
                                .and_then(serde_json::Value::as_str)
                        })
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let until_ns = parse_canonical_i64(until_s)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    IncidentActionKind::Snooze {
                        scope: req.scope.clone().unwrap_or_else(|| "incident".to_owned()),
                        reason: reason_str.clone(),
                        until_ns,
                        max_window_ns: None,
                    }
                }
                "unsnooze" => IncidentActionKind::Unsnooze {
                    reason: reason_str.clone(),
                },
                "maintenance" => {
                    let until_s = req
                        .until_ns
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("until_ns")
                                .and_then(serde_json::Value::as_str)
                        })
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let until_ns = parse_canonical_i64(until_s)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    IncidentActionKind::Maintenance {
                        scope: req.scope.clone().unwrap_or_else(|| "project".to_owned()),
                        reason: reason_str.clone(),
                        until_ns,
                        max_window_ns: None,
                    }
                }
                "maintenance_end" => IncidentActionKind::MaintenanceEnd {
                    reason: reason_str.clone(),
                },
                "note" | "add_note" => IncidentActionKind::AddNote {
                    note: req
                        .note
                        .clone()
                        .or_else(|| {
                            req.payload
                                .get("note")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| reason_str.clone()),
                },
                "set_title" | "title" => IncidentActionKind::SetTitle {
                    title: req
                        .payload
                        .get("title")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(&reason_str)
                        .to_owned(),
                },
                "link" => {
                    let lobj = req
                        .link
                        .as_ref()
                        .or_else(|| req.payload.get("link"))
                        .unwrap_or(&req.payload);
                    let lk = match lobj
                        .get("kind")
                        .or_else(|| lobj.get("link_kind"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("issue")
                    {
                        "condition" => LinkKind::Condition,
                        "issue" => LinkKind::Issue,
                        "release" => LinkKind::Release,
                        "service" => LinkKind::Service,
                        "incident" => LinkKind::Incident,
                        _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
                    };
                    let lid = lobj
                        .get("id")
                        .or_else(|| lobj.get("link_id"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    IncidentActionKind::Link {
                        link: EntityLink {
                            kind: lk,
                            id: lid.to_owned(),
                        },
                    }
                }
                _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            };

            let is_open = matches!(action_kind, IncidentActionKind::Open { .. });
            let origin = if matches!(
                action_kind,
                IncidentActionKind::Impact { .. } | IncidentActionKind::ExpireWindows
            ) {
                ActionOrigin::System
            } else {
                ActionOrigin::Human
            };
            let inc_action = IncidentAction {
                command_id: command_id.clone(),
                expected_version,
                target: IncidentTarget {
                    org_id: org_s.clone(),
                    project_id: proj_s.clone(),
                    incident_id: tid_s.clone(),
                },
                actor: actor_s,
                origin,
                kind: action_kind,
            };

            let ext_events_snap: Vec<crate::phase5::IncidentExternalEvent> = self
                .core
                .phase5
                .incident_external_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(org, project, target_id))
                .cloned()
                .unwrap_or_default();
            let ext_count = ext_events_snap.len() as u64;

            let (next_state, effects, is_new, changed) = {
                let mut book = self
                    .core
                    .phase5
                    .incident_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let existing = book.get_incident(&org_s, &proj_s, &tid_s).cloned();
                if let IncidentActionKind::SetTitle { ref title } = inc_action.kind
                    && existing.as_ref().is_some_and(|e| e.title == *title)
                {
                    return Err(HttpFault::BadRequest("incident_title_unchanged"));
                }
                let is_new = existing.is_none();
                let cur = match existing {
                    Some(st) => st,
                    None if is_open => IncidentState::default(),
                    None => return Err(HttpFault::from(Cause::NotFound)),
                };
                // Map the externally visible version (`book_version + external_events.len()`) back
                // onto `ProjectIncidentBook`'s internal version so actions submitted after a
                // GitLab issue link succeed cleanly without false 409 conflicts.
                let mut book_action = inc_action;
                let displayed_cur_ver = cur.version.saturating_add(ext_count);
                if !is_new && book_action.expected_version == displayed_cur_ver {
                    book_action.expected_version = cur.version;
                } else if !is_new && ext_count > 0 && book_action.expected_version == cur.version {
                    // Stale pre-external-event version when external events exist: force conflict.
                    book_action.expected_version = u64::MAX;
                }
                match apply_incident_action(&cur, book_action, now_ns) {
                    Ok((next, effects)) => {
                        let changed = next.version > cur.version || is_new;
                        if changed || !effects.is_empty() {
                            book.put_incident(next.clone())
                                .map_err(workflow_err_to_http)?;
                        }
                        (next, effects, is_new, changed)
                    }
                    Err(e) => {
                        if let sp_workflow::WorkflowError::Conflict {
                            current_version: Some(cv),
                            ..
                        } = &e
                        {
                            let cmd_id = command_id
                                .parse::<Id>()
                                .unwrap_or_else(|_| OsRng.random_id());
                            let _ = self.core.commit_control_command(
                                CommandScope::OrgScoped { org },
                                Precondition::None,
                                Body::RecordIncidentLateCmd {
                                    org,
                                    project,
                                    incident_id: target_id,
                                    cmd_id,
                                    actor: caller.principal,
                                    stale_version: expected_version,
                                    reason: "stale_expected_version".to_owned(),
                                },
                            );
                            return Err(HttpFault::VersionConflict {
                                detail: "incident_version_conflict",
                                current_version: cv.saturating_add(ext_count),
                            });
                        }
                        return Err(workflow_err_to_http(e));
                    }
                }
            };

            if changed || !effects.is_empty() {
                let should_notify = effects.iter().any(|ef| {
                    matches!(
                        ef,
                        sp_workflow::incidents::IncidentEffect::NotifyStateChange { .. }
                    )
                });
                self.persist_incident_state(org, project, &next_state, is_new, should_notify);
            }

            if changed {
                match req.kind.as_str() {
                    "open" => crate::phase5::enqueue_event_for_org(
                        &self.core,
                        org,
                        project,
                        "incident.opened",
                        "incident",
                        target_id,
                        None,
                    ),
                    "ack" | "acknowledge" => crate::phase5::enqueue_event_for_org(
                        &self.core,
                        org,
                        project,
                        "incident.acknowledged",
                        "incident",
                        target_id,
                        None,
                    ),
                    "resolve" => crate::phase5::enqueue_event_for_org(
                        &self.core,
                        org,
                        project,
                        "incident.resolved",
                        "incident",
                        target_id,
                        None,
                    ),
                    _ => {}
                }
            }

            if changed && !reason_str.trim().is_empty() {
                let mut reasons_guard = self
                    .core
                    .phase5
                    .incident_action_reasons
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                reasons_guard.insert(
                    (
                        org_s.clone(),
                        proj_s.clone(),
                        tid_s.clone(),
                        next_state.version,
                    ),
                    reason_str.clone(),
                );
                let _ = self
                    .core
                    .phase5
                    .state_store
                    .save_incident_action_reasons(&reasons_guard);
            }
            let reasons_snap = self
                .core
                .phase5
                .incident_action_reasons
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let inc_wire =
                incident_to_wire_json_full(&next_state, &[], &reasons_snap, &ext_events_snap);
            let mut resp = inc_wire.clone();
            resp["state"] = serde_json::Value::String("committed".to_owned());
            resp["entity_kind"] = serde_json::Value::String(req.entity_kind);
            resp["kind"] = serde_json::Value::String(req.kind);
            resp["target_id"] = serde_json::Value::String(tid_s);
            resp["revision"] = serde_json::Value::String(format_canonical_u64(
                next_state.version.saturating_add(ext_count),
            ));
            resp["incident"] = inc_wire;
            resp["idempotent"] = serde_json::Value::Bool(effects.is_empty());
            Ok(resp)
        })
    }

    fn policies<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: PolicyMutationRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org)?;
            let project = match req.project.as_deref().filter(|s| !s.is_empty()) {
                Some(p) => parse_id(p)?,
                None => {
                    let vis = caller_visible_projects(
                        &self.core,
                        caller,
                        org,
                        None,
                        Permission::PolicyWrite,
                    )?;
                    *vis.first()
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                }
            };
            let op = req.operation.as_deref().unwrap_or("upsert");
            let is_org_admin = caller_is_org_admin(&self.core, caller, org);
            if !is_org_admin {
                let _scope = authorize_caller_scope(
                    &self.core,
                    caller,
                    org,
                    project,
                    Permission::PolicyWrite,
                )?;
            }

            let build_policy_view = |entry: &StoredNotificationPolicy| {
                let is_admin = caller_is_org_admin(&self.core, caller, org);
                let (dests, retention_views) = {
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let secrets = self
                        .core
                        .phase5
                        .destination_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let dlist: Vec<serde_json::Value> = ctl
                        .state()
                        .workflow()
                        .notification_destinations()
                        .values()
                        .filter(|d| d.org == org)
                        .map(|d| {
                            let kind_str = match d.kind {
                                NotificationChannelKind::Webhook => "webhook",
                                NotificationChannelKind::Smtp => "smtp",
                                NotificationChannelKind::Telegram => "telegram",
                            };
                            let has_secret =
                                !d.secret_ref.is_empty() || secrets.contains_key(&(org, d.dest_id));
                            serde_json::json!({
                                "id": d.dest_id.to_string(),
                                "type": kind_str,
                                "display": d.name,
                                "enabled": d.enabled,
                                "has_secret": has_secret,
                            })
                        })
                        .collect();
                    let rlist: Vec<serde_json::Value> = ctl
                        .state()
                        .registry()
                        .retention_overrides()
                        .values()
                        .filter(|r| {
                            r.org == org && (r.project.is_none() || r.project == Some(project))
                        })
                        .map(|r| {
                            serde_json::json!({
                                "signal": retention_signal_name(r.kind),
                                "days": r.days,
                            })
                        })
                        .collect();
                    (dlist, rlist)
                };
                let rev_s = format_canonical_u64(entry.revision);
                let notif_rev = entry.notification_revision.max(1);
                let src = if entry.notification_revision <= 1 {
                    "default"
                } else {
                    "project"
                };
                let max_supp = if entry.max_suppression_ns > 0 {
                    entry.max_suppression_ns
                } else {
                    86_400_000_000_000i64
                };
                let reg_min = if entry.regression_min > 0 {
                    entry.regression_min
                } else {
                    1u32
                };
                let notif_view = serde_json::json!({
                    "source": src,
                    "revision": format_canonical_u64(notif_rev),
                    "min_operations": entry.config.min_operations,
                    "min_failures": entry.config.min_occurrences,
                    "rate_basis_points": entry.config.rate_bps,
                    "regression_min": reg_min,
                    "critical_codes": entry.config.critical_codes.iter().cloned().collect::<Vec<_>>(),
                    "first_reminder_ns": format_canonical_i64(entry.config.first_reminder_ns),
                    "reminder_every_ns": format_canonical_i64(entry.config.reminder_every_ns),
                    "max_suppression_ns": format_canonical_i64(max_supp),
                    "default_zone": entry.config.default_zone,
                });
                serde_json::json!({
                    "org": org.to_string(),
                    "project": project.to_string(),
                    "project_id": project.to_string(),
                    "revision": rev_s,
                    "manage_destinations": is_admin,
                    "notification": notif_view,
                    "destinations": dests,
                    "retention": retention_views,
                    "policy": entry.config,
                })
            };

            if op == "read" {
                let entry = self
                    .core
                    .phase5
                    .notification_policies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, project))
                    .cloned()
                    .unwrap_or_default();
                return Ok(build_policy_view(&entry));
            }

            let change_kind = req
                .change
                .as_ref()
                .and_then(|c| c.get("kind"))
                .and_then(serde_json::Value::as_str);

            if change_kind == Some("destination") {
                if !is_org_admin {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }

            if change_kind == Some("retention") || req.retention.is_some() {
                let ret_obj = req
                    .change
                    .as_ref()
                    .and_then(|c| c.get("retention"))
                    .or(req.retention.as_ref())
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let sig_str = ret_obj
                    .get("signal")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let ret_kind = parse_retention_signal_name(sig_str)?;
                let days_u64 = ret_obj
                    .get("days")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                if days_u64 == 0 || days_u64 > 3650 {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                let days = u16::try_from(days_u64)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let updated_entry = {
                    let mut map = self
                        .core
                        .phase5
                        .notification_policies
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let mut entry = map.get(&(org, project)).cloned().unwrap_or_default();
                    if !req.command_id.trim().is_empty()
                        && entry.commands.contains_key(&req.command_id)
                    {
                        let view = build_policy_view(&entry);
                        return Ok(serde_json::json!({
                            "ok": true,
                            "state": "committed",
                            "revision": format_canonical_u64(entry.revision),
                            "org": org.to_string(),
                            "project": project.to_string(),
                            "project_id": project.to_string(),
                            "policy": view,
                        }));
                    }
                    // Per-object optimistic concurrency: conflict ONLY if THIS signal changed
                    // after `expected_revision` (an unrelated signal change is NOT a conflict).
                    if !req.expected_revision.trim().is_empty() {
                        let expected = parse_canonical_u64(&req.expected_revision)
                            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                        let last_sig_rev =
                            entry.retention_revisions.get(sig_str).copied().unwrap_or(0);
                        if last_sig_rev > expected {
                            return Err(HttpFault::VersionConflict {
                                detail: "policy_revision_conflict",
                                current_version: entry.revision,
                            });
                        }
                    }
                    entry.revision = entry.revision.saturating_add(1);
                    entry
                        .retention_revisions
                        .insert(sig_str.to_owned(), entry.revision);
                    if !req.command_id.trim().is_empty() {
                        entry
                            .commands
                            .insert(req.command_id.clone(), entry.revision);
                    }
                    map.insert((org, project), entry.clone());
                    entry
                };
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::SetRetentionOverride {
                            org,
                            project: Some(project),
                            kind: ret_kind,
                            days,
                            actor: caller.principal,
                            audit_id: OsRng.random_id(),
                            request_id: ctx.request_id,
                            reason: req.reason.clone(),
                        },
                    )
                    .map_err(HttpFault::from)?;
                self.core
                    .phase5
                    .state_store
                    .save_notification_policy(org, project, &updated_entry)
                    .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
                let view = build_policy_view(&updated_entry);
                return Ok(serde_json::json!({
                    "ok": true,
                    "state": "committed",
                    "revision": format_canonical_u64(updated_entry.revision),
                    "org": org.to_string(),
                    "project": project.to_string(),
                    "project_id": project.to_string(),
                    "policy": view,
                }));
            }

            let change_body = req
                .change
                .as_ref()
                .and_then(|c| c.get("notification").or(Some(c)))
                .or(req.notification.as_ref())
                .unwrap_or(&req.payload);

            let updated_entry = {
                let mut map = self
                    .core
                    .phase5
                    .notification_policies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut entry = map.get(&(org, project)).cloned().unwrap_or_default();
                if !req.command_id.trim().is_empty() && entry.commands.contains_key(&req.command_id)
                {
                    let view = build_policy_view(&entry);
                    return Ok(serde_json::json!({
                        "ok": true,
                        "state": "committed",
                        "revision": format_canonical_u64(entry.revision),
                        "org": org.to_string(),
                        "project": project.to_string(),
                        "project_id": project.to_string(),
                        "policy": view,
                    }));
                }
                if !req.expected_revision.trim().is_empty() {
                    let expected = parse_canonical_u64(&req.expected_revision)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if expected != entry.revision {
                        return Err(HttpFault::VersionConflict {
                            detail: "policy_revision_conflict",
                            current_version: entry.revision,
                        });
                    }
                }
                if let Some(w) = parse_opt_i64_field(change_body, "window_ns")? {
                    entry.config.window_ns = w;
                }
                if let Some(m) = change_body
                    .get("min_operations")
                    .and_then(serde_json::Value::as_u64)
                {
                    entry.config.min_operations = m;
                }
                if let Some(m) = change_body
                    .get("min_occurrences")
                    .or_else(|| change_body.get("min_failures"))
                    .and_then(serde_json::Value::as_u64)
                {
                    entry.config.min_occurrences = m;
                }
                if let Some(r) = change_body
                    .get("rate_bps")
                    .or_else(|| change_body.get("rate_basis_points"))
                    .and_then(serde_json::Value::as_u64)
                {
                    entry.config.rate_bps = u32::try_from(r)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                }
                if let Some(rm) = change_body
                    .get("regression_min")
                    .and_then(serde_json::Value::as_u64)
                {
                    entry.regression_min = u32::try_from(rm.max(1))
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                }
                if let Some(fr) = parse_opt_i64_field(change_body, "first_reminder_ns")? {
                    entry.config.first_reminder_ns = fr;
                }
                if let Some(re) = parse_opt_i64_field(change_body, "reminder_every_ns")? {
                    entry.config.reminder_every_ns = re;
                }
                if let Some(ms) = parse_opt_i64_field(change_body, "max_suppression_ns")? {
                    entry.max_suppression_ns = ms;
                }
                if let Some(z) = change_body
                    .get("default_zone")
                    .and_then(serde_json::Value::as_str)
                {
                    entry.config.default_zone = if z.trim().is_empty() {
                        "UTC".to_owned()
                    } else {
                        z.to_owned()
                    };
                }
                if let Some(arr) = change_body
                    .get("critical_codes")
                    .and_then(serde_json::Value::as_array)
                {
                    entry.config.critical_codes = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                }
                entry.config.validate().map_err(workflow_err_to_http)?;
                entry.revision = entry.revision.saturating_add(1);
                entry.notification_revision = entry.notification_revision.max(1).saturating_add(1);
                if !req.command_id.trim().is_empty() {
                    entry
                        .commands
                        .insert(req.command_id.clone(), entry.revision);
                }
                map.insert((org, project), entry.clone());
                entry
            };
            let _ = self.core.commit_control_command(
                CommandScope::OrgScoped { org },
                Precondition::None,
                Body::Audit {
                    audit_id: OsRng.random_id(),
                    principal: caller.principal,
                    org,
                    action: sp_control::audit::AuditAction::PolicyChange,
                    target_id: project,
                    policy_epoch: self.core.control_applied_index(),
                    outcome_code: 0,
                    request_id: ctx.request_id,
                    reason: req.reason.clone(),
                },
            );
            self.core
                .phase5
                .state_store
                .save_notification_policy(org, project, &updated_entry)
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let view = build_policy_view(&updated_entry);
            Ok(serde_json::json!({
                "ok": true,
                "state": "committed",
                "revision": format_canonical_u64(updated_entry.revision),
                "org": org.to_string(),
                "project": project.to_string(),
                "project_id": project.to_string(),
                "policy": view,
            }))
        })
    }

    fn exports<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ExportRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org)?;
            let project = parse_id(&req.project)?;
            let scope = authorize_caller_scope(
                &self.core,
                caller,
                org,
                project,
                Permission::TelemetryRead,
            )?;
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
                .unwrap_or(1)
                .max(1);
            let vis_fp = self.caller_vis_fp(caller, org, &[project]);
            let snap = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                OrgEpochSnapshot {
                    policy_epoch: state_policy_epoch(ctl.state(), org),
                    delete_generation: state_delete_generation(ctl.state(), org),
                }
            };

            let op = req.operation.as_deref().unwrap_or("create");
            match op {
                "create" => {
                    let sig_str = req
                        .signal
                        .as_deref()
                        .or_else(|| {
                            req.selector
                                .get("signal")
                                .and_then(serde_json::Value::as_str)
                        })
                        .unwrap_or("error");
                    let signal = parse_signal_str(sig_str)?;
                    let (start_ns, end_ns) =
                        parse_window_ns(req.start_ns.as_deref(), req.end_ns.as_deref(), now_ns)?;
                    let (rows, _watermarks) = self
                        .core
                        .scan_signal_durable(&scope, &[project], signal, start_ns, end_ns)
                        .await
                        .map_err(HttpFault::from)?;
                    let mut ndjson = Vec::new();
                    let mut exported_rows = 0usize;
                    for row in &rows {
                        let Some((time_ns_out, union_payload)) =
                            export_row_to_union_json(signal, row, req.source.is_some())
                        else {
                            continue;
                        };
                        exported_rows += 1;
                        let line = serde_json::json!({
                            "slot": row.slot.get(),
                            "index": format_canonical_u64(row.index),
                            "project": row.project.to_string(),
                            "time_ns": format_canonical_i64(time_ns_out),
                            "kind": sig_str,
                            "payload": union_payload,
                        });
                        if let Ok(b) = serde_json::to_vec(&line) {
                            ndjson.extend_from_slice(&b);
                            ndjson.push(b'\n');
                        }
                    }
                    let wreq = WorkflowExportRequest {
                        org_id: org.to_string(),
                        project_id: project.to_string(),
                        principal_id: caller.principal.to_string(),
                        signal: sig_str.to_owned(),
                        restricted_source: req.source.clone(),
                        start_ns,
                        end_ns,
                    };
                    let grant = self
                        .core
                        .phase5
                        .exports
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .create_export(&wreq, vis_fp, snap, &ndjson, now_ns)
                        .map_err(workflow_err_to_http)?;
                    let op_id = crate::crypto::OsRng.random_id().to_string();
                    self.core
                        .phase5
                        .export_id_aliases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(op_id.clone(), grant.export_id.clone());
                    let chunks_u64 = (grant.total_chunks.max(1)) as u64;
                    Ok(serde_json::json!({
                        "operation": {
                            "id": op_id,
                            "kind": "export",
                            "phase": "running",
                            "generation": format_canonical_u64(grant.key.delete_generation),
                            "progress": format_canonical_u64(ndjson.len() as u64),
                            "chunks": format_canonical_u64(chunks_u64),
                        },
                        "ticket": op_id,
                        "export_id": grant.export_id,
                        "status": "ready",
                        "total_chunks": grant.total_chunks,
                        "rows": exported_rows,
                        "expires_at_ns": format_canonical_i64(grant.expires_at_ns),
                        "policy_epoch": format_canonical_u64(grant.key.policy_epoch),
                        "delete_generation": format_canonical_u64(grant.key.delete_generation),
                    }))
                }
                "status" => {
                    let req_export_id = req
                        .export_id
                        .as_deref()
                        .or(req.ticket.as_deref())
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let export_id = self
                        .core
                        .phase5
                        .export_id_aliases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(req_export_id)
                        .cloned()
                        .unwrap_or_else(|| req_export_id.to_owned());
                    let mgr = self
                        .core
                        .phase5
                        .exports
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let chunk = mgr
                        .read_chunk(&export_id, &org.to_string(), vis_fp, snap, 0, now_ns)
                        .map_err(workflow_err_to_http)?;
                    let first_chunk_bytes = chunk.data.len();
                    let mut total_bytes = first_chunk_bytes as u64;
                    let mut chunks_u64: u64 = 1;
                    let mut is_last = chunk.last;
                    while !is_last {
                        let next_c = mgr
                            .read_chunk(
                                &export_id,
                                &org.to_string(),
                                vis_fp,
                                snap,
                                chunks_u64 as usize,
                                now_ns,
                            )
                            .map_err(workflow_err_to_http)?;
                        total_bytes = total_bytes.saturating_add(next_c.data.len() as u64);
                        chunks_u64 = chunks_u64.saturating_add(1);
                        is_last = next_c.last;
                    }
                    Ok(serde_json::json!({
                        "id": req_export_id,
                        "kind": "export",
                        "phase": "complete",
                        "generation": format_canonical_u64(snap.delete_generation),
                        "progress": format_canonical_u64(total_bytes),
                        "chunks": format_canonical_u64(chunks_u64),
                        "export_id": export_id,
                        "status": "ready",
                        "first_chunk_bytes": first_chunk_bytes,
                        "policy_epoch": format_canonical_u64(snap.policy_epoch),
                        "delete_generation": format_canonical_u64(snap.delete_generation),
                    }))
                }
                _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            }
        })
    }

    fn download_export<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ExportRequest,
    ) -> BoxFuture<'a, Result<Box<dyn ByteChunkStream>, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org)?;
            let project = parse_id(&req.project)?;
            let _scope = authorize_caller_scope(
                &self.core,
                caller,
                org,
                project,
                Permission::TelemetryRead,
            )?;
            let req_export_id = req
                .export_id
                .as_deref()
                .or(req.ticket.as_deref())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let export_id = self
                .core
                .phase5
                .export_id_aliases
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(req_export_id)
                .cloned()
                .unwrap_or_else(|| req_export_id.to_owned());
            let vis_fp = self.caller_vis_fp(caller, org, &[project]);
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos())
                .unwrap_or(1)
                .max(1);
            let snap = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                OrgEpochSnapshot {
                    policy_epoch: state_policy_epoch(ctl.state(), org),
                    delete_generation: state_delete_generation(ctl.state(), org),
                }
            };
            self.core
                .phase5
                .exports
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_chunk(&export_id, &org.to_string(), vis_fp, snap, 0, now_ns)
                .map_err(workflow_err_to_http)?;
            Ok(Box::new(OwnedExportChunkStream {
                core: self.core.clone(),
                org,
                export_id,
                vis_fp,
                next_chunk: 0,
                done: false,
            }) as Box<dyn ByteChunkStream>)
        })
    }

    fn lifecycle_operation<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        id: Id,
        org: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            if let Some((op_org, view)) = crate::backends::load_operation(&self.core, id)? {
                if let Some(want_org) = org
                    && want_org != op_org
                {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                if !caller_is_org_admin(&self.core, caller, op_org) {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                return Ok(view);
            }
            let found_del = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                ctl.state()
                    .workflow()
                    .entity_deletions()
                    .values()
                    .find(|d| d.op_id == id && org.is_none_or(|o| d.org == o))
                    .cloned()
            };
            if let Some(del) = found_del {
                if !caller_is_org_admin(&self.core, caller, del.org) {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                let phase = if del.complete {
                    "complete"
                } else if !del.acked_voters.is_empty() {
                    "reclaiming"
                } else {
                    "fencing"
                };
                let progress = if del.complete {
                    100
                } else if del.required_voters.is_empty() {
                    50
                } else {
                    ((del.acked_voters.len() * 100) / del.required_voters.len()).min(99) as u8
                };
                return Ok(LifecycleOperationView {
                    id: del.op_id.to_string(),
                    kind: "entity_deletion".to_owned(),
                    phase: phase.to_owned(),
                    generation: format_canonical_u64(del.coverage_epoch),
                    progress,
                    safe_reason: None,
                    operation: Some(del.op_id.to_string()),
                    operation_id: Some(del.op_id.to_string()),
                    source: None,
                    org: Some(del.org.to_string()),
                    state: Some("ready".to_owned()),
                    physical: Some(if del.complete { "done" } else { "pending" }.to_owned()),
                    physical_deadline: Some("0".to_owned()),
                    backup_deadline: Some("0".to_owned()),
                    applied_barriers: Some(if del.complete { 64 } else { 0 }),
                    pending_groups: Some(if del.complete { 0 } else { 64 }),
                });
            }
            Err(HttpFault::from(Cause::NotFound))
        })
    }

    fn handle_workflow_route<'a>(
        &'a self,
        ctx: AuthContext,
        route: &'static str,
        caller: &'a CallerIdentity,
        req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            match route {
                "incidents_get" => self.incidents_get(caller, req).await,
                "incidents_related" => self.incidents_related(caller, req).await,
                "queue" => self.queue(caller, req).await,
                "destinations" => self.destinations(ctx, caller, req).await,
                "jobs_definitions" => self.jobs_definitions(caller, req).await,
                "jobs_list" => self.jobs_list(caller, req).await,
                "jobs_view" => self.jobs_view(caller, req).await,
                "jobs_schedule_evidence" => self.jobs_schedule_evidence(caller, req).await,
                "jobs_correct" => self.jobs_correct(caller, req).await,
                "releases_register" => self.releases_register(caller, req).await,
                "evidence_frames" => self.evidence_frames(caller, req).await,
                "evidence_release" => self.evidence_release(caller, req).await,
                "evidence_issue" => self.evidence_issue(caller, req).await,
                "evidence_occurrence" => self.evidence_occurrence(caller, req).await,
                "traces_view" => self.traces_view(caller, req).await,
                "profiles_view" => self.profiles_view(caller, req).await,
                _ => Err(HttpFault::from(Cause::Unsupported)),
            }
        })
    }

    fn stream_replay<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<ReplayStreamResponse, HttpFault>> {
        Box::pin(async move {
            let (org, req_proj) = extract_scoped_org_project(&req)?;
            let projects =
                caller_visible_projects(&self.core, caller, org, req_proj, Permission::ReplayRead)?;
            let project = *projects
                .first()
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            let scope =
                authorize_caller_scope(&self.core, caller, org, project, Permission::ReplayRead)?;
            let replay_id_s = req
                .replay
                .as_deref()
                .or(req.id.as_deref())
                .or_else(|| {
                    req.payload
                        .get("replay_id")
                        .or_else(|| req.payload.get("replay"))
                        .or_else(|| req.payload.get("id"))
                        .and_then(serde_json::Value::as_str)
                })
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let replay_id = parse_id(replay_id_s)?;

            let from_seq = match &req.from {
                Some(serde_json::Value::String(s)) if !s.is_empty() => parse_canonical_u64(s)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?,
                Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
                _ => 0,
            };
            let to_seq = req
                .to
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_canonical_u64)
                .transpose()
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .unwrap_or(0);

            let initial_delete_gen = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let deleted = ctl.state().workflow().entity_deletions().values().any(|d| {
                    d.org == org
                        && d.project == project
                        && d.kind == EntityKind::Replay
                        && d.entity_id == replay_id
                });
                if deleted
                    || state_org_closing(ctl.state(), org)
                    || state_project_closing(ctl.state(), org, project)
                {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                let dg = state_delete_generation(ctl.state(), org);
                let deleted_replays: Vec<(Id, Id)> = ctl
                    .state()
                    .workflow()
                    .entity_deletions()
                    .values()
                    .filter(|d| d.org == org && d.kind == EntityKind::Replay)
                    .map(|d| (d.project, d.entity_id))
                    .collect();
                self.core.phase5.replay_control.with_state_mut(|st| {
                    st.delete_generations.insert(org, dg);
                    for (p, rid) in deleted_replays {
                        let rule = sp_artifacts::replays::ReplayDeletionRule::EntityReplay {
                            org,
                            project: p,
                            replay: rid,
                        };
                        if !st.deletions.contains(&rule) {
                            st.deletions.push(rule);
                        }
                    }
                });
                dg
            };

            let (rows, _watermarks) = self
                .core
                .scan_signal_durable(&scope, &projects, Signal::ReplayChunk, i64::MIN, i64::MAX)
                .await
                .map_err(HttpFault::from)?;

            let snapshot_storage = MemoryReplayStorage::new(project);
            for row in &rows {
                if let Some(wire) = decode_scanned_wire_record(row)
                    && let WirePayload::ReplayChunk(chunk) = wire.payload
                    && (chunk.replay_id == replay_id || chunk.session_id == replay_id)
                {
                    snapshot_storage.insert_raw_row(org, row.project, chunk);
                }
            }

            let target_replay_id = rows
                .iter()
                .filter_map(decode_scanned_wire_record)
                .find_map(|w| match w.payload {
                    WirePayload::ReplayChunk(c)
                        if c.replay_id == replay_id || c.session_id == replay_id =>
                    {
                        Some(c.replay_id)
                    }
                    _ => None,
                })
                .unwrap_or(replay_id);

            let authorizer = AppLiveScopeAuthorizer {
                core: self.core.clone(),
            };
            let svc = ReplayService::new(
                snapshot_storage,
                authorizer,
                (*self.core.phase5.replay_control).clone(),
            );
            let mut stream = svc
                .read(
                    scope.clone(),
                    target_replay_id,
                    ReplayWindow {
                        from: from_seq,
                        to: to_seq,
                    },
                )
                .map_err(HttpFault::from)?;

            if req.probe == Some(true) {
                return Ok(ReplayStreamResponse::ProbeOk(serde_json::json!({
                    "ok": true,
                    "org": org.to_string(),
                    "project": project.to_string(),
                    "replay_id": target_replay_id.to_string(),
                })));
            }

            let mut events = VecDeque::new();
            while let Some(ev) = stream.next_event() {
                let term = matches!(ev.kind, ReplayEventKind::Revoke | ReplayEventKind::Error);
                events.push_back(ev);
                if term {
                    break;
                }
            }

            Ok(ReplayStreamResponse::Ndjson(Box::new(
                OwnedReplayNdjsonStream {
                    core: self.core.clone(),
                    scope,
                    org,
                    project,
                    replay_id: target_replay_id,
                    initial_delete_gen,
                    sent_open: false,
                    events,
                    done: false,
                },
            )))
        })
    }
}

fn parse_opt_i64_field(obj: &serde_json::Value, key: &str) -> Result<Option<i64>, HttpFault> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if let Some(n) = v.as_i64() {
        return Ok(Some(n));
    }
    if let Some(s) = v.as_str() {
        let n = parse_canonical_i64(s)
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        return Ok(Some(n));
    }
    Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)))
}

fn retention_signal_name(kind: sp_control::registry::RetentionKind) -> &'static str {
    match kind {
        sp_control::registry::RetentionKind::Signal(Signal::Metric) => "metrics",
        sp_control::registry::RetentionKind::Signal(Signal::Log) => "logs",
        sp_control::registry::RetentionKind::Signal(Signal::Span) => "traces",
        sp_control::registry::RetentionKind::Signal(Signal::Error) => "errors",
        sp_control::registry::RetentionKind::Signal(Signal::ReplayChunk) => "replays",
        sp_control::registry::RetentionKind::Signal(Signal::ProfileChunk) => "profiles",
        sp_control::registry::RetentionKind::Signal(Signal::JobAttempt) => "jobs",
        sp_control::registry::RetentionKind::RestrictedRaw => "restricted_raw",
        sp_control::registry::RetentionKind::Audit => "audit",
        _ => "default",
    }
}

fn parse_retention_signal_name(s: &str) -> Result<sp_control::registry::RetentionKind, HttpFault> {
    match s {
        "metric" | "metrics" => Ok(sp_control::registry::RetentionKind::Signal(Signal::Metric)),
        "log" | "logs" => Ok(sp_control::registry::RetentionKind::Signal(Signal::Log)),
        "span" | "spans" | "trace" | "traces" => {
            Ok(sp_control::registry::RetentionKind::Signal(Signal::Span))
        }
        "error" | "errors" => Ok(sp_control::registry::RetentionKind::Signal(Signal::Error)),
        "replay" | "replays" | "replay_chunk" => Ok(sp_control::registry::RetentionKind::Signal(
            Signal::ReplayChunk,
        )),
        "profile" | "profiles" | "profile_chunk" => Ok(
            sp_control::registry::RetentionKind::Signal(Signal::ProfileChunk),
        ),
        "job" | "jobs" | "job_attempt" => Ok(sp_control::registry::RetentionKind::Signal(
            Signal::JobAttempt,
        )),
        "restricted_raw" => Ok(sp_control::registry::RetentionKind::RestrictedRaw),
        "audit" => Ok(sp_control::registry::RetentionKind::Audit),
        _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
    }
}

fn regression_explanation_to_wire_json(
    r: &RegressionExplanationRecord,
    with_issue: bool,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "occurrence": r.occurrence,
        "event_time_ns": format_canonical_i64(r.event_time_ns),
        "resolution_time_ns": format_canonical_i64(r.resolution_time_ns),
        "window_ns": format_canonical_i64(r.window_ns),
        "eligible": r.eligible,
        "ancestry_known": r.ancestry_known,
        "reopened": r.reopened,
        "reason": r.reason,
        "frontier": r.frontier,
        "threshold": r.threshold,
        "qualifying": r.qualifying,
    });
    if let Some(ref rel) = r.evidence_release {
        obj["evidence_release"] = serde_json::Value::String(rel.clone());
    }
    if with_issue {
        obj["issue"] = serde_json::Value::String(r.issue.clone());
    }
    obj
}

fn parse_job_definition_meta(
    def_obj: &serde_json::Value,
    req: &ScopedEntityRequest,
    cur_rev: u64,
    existing: Option<&StoredJobDefinitionMeta>,
    now_ns: i64,
) -> Result<StoredJobDefinitionMeta, HttpFault> {
    let rev_parsed = def_obj
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| parse_canonical_u64(s).ok())
        .or_else(|| def_obj.get("revision").and_then(serde_json::Value::as_u64));
    let revision = rev_parsed
        .filter(|&r| r > 0)
        .unwrap_or_else(|| cur_rev.saturating_add(1).max(1));
    let effective_from_ns = def_obj
        .get("effective_from_ns")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| parse_canonical_i64(s).ok())
        .or_else(|| {
            def_obj
                .get("effective_from_ns")
                .and_then(serde_json::Value::as_i64)
        })
        .unwrap_or(now_ns)
        .max(0);
    let sched_obj = def_obj
        .get("schedule")
        .or(req.schedule.as_ref())
        .and_then(serde_json::Value::as_object);
    let cron = sched_obj
        .and_then(|s| s.get("cron").and_then(serde_json::Value::as_str))
        .or(req.cron.as_deref())
        .or_else(|| {
            def_obj
                .get("schedule_expr")
                .or_else(|| def_obj.get("cron"))
                .and_then(serde_json::Value::as_str)
        })
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let timezone = sched_obj
        .and_then(|s| s.get("timezone").and_then(serde_json::Value::as_str))
        .or(req.timezone.as_deref())
        .or_else(|| {
            def_obj
                .get("zone")
                .or_else(|| def_obj.get("timezone"))
                .and_then(serde_json::Value::as_str)
        })
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    if let Some(ref tz) = timezone {
        Zone::load(tz).map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
    }
    if let Some(ref expr) = cron
        && CronSchedule::parse(expr).is_none()
    {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let grace_ns = def_obj
        .get("grace_ns")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| parse_canonical_i64(s).ok())
        .or_else(|| def_obj.get("grace_ns").and_then(serde_json::Value::as_i64))
        .or_else(|| {
            req.grace_ns
                .as_deref()
                .and_then(|s| parse_canonical_i64(s).ok())
        })
        .unwrap_or(DEFAULT_GRACE_NS)
        .max(0);
    let max_runtime_ns = def_obj
        .get("max_runtime_ns")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| parse_canonical_i64(s).ok())
        .or_else(|| {
            def_obj
                .get("max_runtime_ns")
                .and_then(serde_json::Value::as_i64)
        })
        .unwrap_or(0)
        .max(0);
    let observer_stale_after_ns = def_obj
        .get("observer_stale_after_ns")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| parse_canonical_i64(s).ok())
        .or_else(|| {
            def_obj
                .get("observer_stale_after_ns")
                .and_then(serde_json::Value::as_i64)
        })
        .unwrap_or(600_000_000_000)
        .max(0);
    let overlap = def_obj
        .get("overlap")
        .and_then(serde_json::Value::as_str)
        .or(req.overlap.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("allow")
        .to_owned();
    let revisions_count = existing.map_or(1, |m| {
        if revision > m.revision {
            m.revisions_count.saturating_add(1)
        } else {
            m.revisions_count.max(1)
        }
    });
    Ok(StoredJobDefinitionMeta {
        revision,
        effective_from_ns,
        cron,
        timezone,
        grace_ns,
        max_runtime_ns,
        observer_stale_after_ns,
        overlap,
        retired: false,
        revisions_count,
    })
}

fn job_definition_meta_to_wire_json(
    meta: Option<&StoredJobDefinitionMeta>,
    def: Option<&JobDefinition>,
) -> serde_json::Value {
    if let Some(m) = meta {
        let mut obj = serde_json::json!({
            "revision": format_canonical_u64(m.revision.max(1)),
            "effective_from_ns": format_canonical_i64(m.effective_from_ns.max(0)),
            "grace_ns": format_canonical_i64(m.grace_ns.max(0)),
            "max_runtime_ns": format_canonical_i64(m.max_runtime_ns.max(0)),
            "observer_stale_after_ns": format_canonical_i64(m.observer_stale_after_ns.max(0)),
            "overlap": m.overlap,
        });
        if let Some(ref cron) = m.cron {
            obj["schedule"] = serde_json::json!({
                "cron": cron,
                "timezone": m.timezone.as_deref().unwrap_or("UTC"),
            });
        }
        return obj;
    }
    if let Some(d) = def {
        let overlap_s = match d.overlap {
            OverlapPolicy::Allow => "allow",
            OverlapPolicy::Skip => "skip",
            OverlapPolicy::Replace => "replace",
            OverlapPolicy::Queue => "queue",
        };
        return serde_json::json!({
            "revision": "1",
            "effective_from_ns": "0",
            "grace_ns": format_canonical_i64(d.grace_ns.max(0)),
            "max_runtime_ns": "0",
            "observer_stale_after_ns": "600000000000",
            "overlap": overlap_s,
        });
    }
    serde_json::json!({})
}

fn effective_job_observer(
    explicit: Option<&StoredJobObserverEvidence>,
    meta: Option<&StoredJobDefinitionMeta>,
    state: &JobState,
    project: Id,
    proj_max_ev_ns: i64,
    now_ns: i64,
) -> Option<StoredJobObserverEvidence> {
    if let Some(obs) = explicit {
        return Some(obs.clone());
    }
    // Built-in journal observer for active catalogue-authored schedules when at least one run
    // has been delivered for this job (`internal/appcore/producers_jobs.go` 15m late-arrival window).
    let m = meta?;
    if m.retired || m.cron.is_none() || state.runs.is_empty() {
        return None;
    }
    const JOB_LOOKBACK_NS: i64 = 15 * 60 * 1_000_000_000;
    let max_seen = proj_max_ev_ns.max(
        state
            .runs
            .values()
            .map(|r| job_run_end_ns(state, r))
            .max()
            .unwrap_or(0),
    );
    if max_seen <= 0 {
        return None;
    }
    let complete_through = max_seen.saturating_sub(JOB_LOOKBACK_NS).clamp(0, now_ns);
    Some(StoredJobObserverEvidence {
        observer: project.to_string(),
        observed_at_ns: now_ns,
        complete_through_ns: complete_through,
        healthy: true,
    })
}

struct CronField {
    allowed: Vec<bool>,
    offset: u8,
}

impl CronField {
    fn parse(spec: &str, min: u8, max: u8, wrap_seven_to_zero: bool) -> Option<Self> {
        let len = usize::from(max - min) + 1;
        let mut allowed = vec![false; len];
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            let (range_s, step) = if let Some((r, s)) = part.split_once('/') {
                let st: u8 = s.parse().ok()?;
                if st == 0 {
                    return None;
                }
                (r, st)
            } else {
                (part, 1)
            };
            let (start, end) = if range_s == "*" {
                (min, max)
            } else if let Some((a, b)) = range_s.split_once('-') {
                (a.parse::<u8>().ok()?, b.parse::<u8>().ok()?)
            } else {
                let v = range_s.parse::<u8>().ok()?;
                (v, v)
            };
            let norm = |v: u8| -> Option<u8> {
                if wrap_seven_to_zero && v == 7 {
                    Some(0)
                } else if v >= min && v <= max {
                    Some(v)
                } else {
                    None
                }
            };
            let s_val = norm(start)?;
            let e_val = norm(end)?;
            if s_val > e_val {
                return None;
            }
            let mut cur = s_val;
            while cur <= e_val {
                allowed[usize::from(cur - min)] = true;
                match cur.checked_add(step) {
                    Some(n) => cur = n,
                    None => break,
                }
            }
        }
        Some(Self {
            allowed,
            offset: min,
        })
    }

    fn matches(&self, val: u8) -> bool {
        val >= self.offset
            && self
                .allowed
                .get(usize::from(val - self.offset))
                .copied()
                .unwrap_or(false)
    }
}

struct CronSchedule {
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    fn parse(expr: &str) -> Option<Self> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return None;
        }
        Some(Self {
            minute: CronField::parse(parts[0], 0, 59, false)?,
            hour: CronField::parse(parts[1], 0, 23, false)?,
            dom: CronField::parse(parts[2], 1, 31, false)?,
            month: CronField::parse(parts[3], 1, 12, false)?,
            dow: CronField::parse(parts[4], 0, 6, true)?,
            dom_wildcard: parts[2] == "*",
            dow_wildcard: parts[4] == "*",
        })
    }

    fn matches_day(&self, month: u8, day: u8, dow: u8) -> bool {
        if !self.month.matches(month) {
            return false;
        }
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (false, true) => self.dom.matches(day),
            (true, false) => self.dow.matches(dow),
            (false, false) => self.dom.matches(day) || self.dow.matches(dow),
        }
    }
}

fn civil_from_days(z: i64) -> (i32, u8, u8, u8) {
    let dow = (z + 4).rem_euclid(7) as u8;
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8, dow)
}

/// Evaluates scheduled occurrences and nonexistent (spring-forward skipped) local times
/// in `(from_ns, through_ns]` for a 5-field cron expression in IANA timezone `tz`.
fn cron_occurrences_and_skips(
    cron_expr: &str,
    tz_name: &str,
    from_ns: i64,
    through_ns: i64,
) -> (Vec<(i64, u8, String)>, Vec<String>) {
    let Some(sched) = CronSchedule::parse(cron_expr) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(zone) = Zone::load(tz_name) else {
        return (Vec::new(), Vec::new());
    };
    if through_ns <= from_ns {
        return (Vec::new(), Vec::new());
    }
    const SEVEN_DAYS_NS: i64 = 7 * 86_400 * 1_000_000_000;
    let start_ns = from_ns.max(through_ns.saturating_sub(SEVEN_DAYS_NS));
    let start_day = (start_ns / 1_000_000_000).div_euclid(86_400) - 1;
    let end_day = (through_ns / 1_000_000_000).div_euclid(86_400) + 1;
    let mut runs: Vec<(i64, u8, String)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let zone_hash = format_hash_hex(&sp_model::sha256(zone.name().as_bytes()));
    let zone_tag = &zone_hash[..8];
    for day_idx in start_day..=end_day {
        let (year, month, day, dow) = civil_from_days(day_idx);
        if !sched.matches_day(month, day, dow) {
            continue;
        }
        for h in 0..24u8 {
            if !sched.hour.matches(h) {
                continue;
            }
            for m in 0..60u8 {
                if !sched.minute.matches(m) {
                    continue;
                }
                match zone.resolve_local(year, month, day, h, m, 0) {
                    Ok(LocalResolution::Unique(ts)) => {
                        let ns = ts.saturating_mul(1_000_000_000);
                        if ns > from_ns && ns <= through_ns {
                            let key = format!("s.{ns}.f0.{zone_tag}");
                            runs.push((ns, 0, key));
                        }
                    }
                    Ok(LocalResolution::Ambiguous { fold0, fold1 }) => {
                        for (fold, ts) in [(0u8, fold0), (1u8, fold1)] {
                            let ns = ts.saturating_mul(1_000_000_000);
                            if ns > from_ns && ns <= through_ns {
                                let key = format!("s.{ns}.f{fold}.{zone_tag}");
                                runs.push((ns, fold, key));
                            }
                        }
                    }
                    Ok(LocalResolution::Gap {
                        next_valid_unix_secs,
                        ..
                    }) => {
                        let near_ns = next_valid_unix_secs.saturating_mul(1_000_000_000);
                        if near_ns > from_ns && near_ns <= through_ns {
                            let label = format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}");
                            if !skipped.contains(&label) {
                                skipped.push(label);
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }
    runs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    (runs, skipped)
}

fn attempt_effective_state(
    att: &sp_workflow::jobs::Attempt,
    corrs: &[StoredAttemptCorrection],
) -> sp_workflow::jobs::AttemptState {
    if let Some(latest) = corrs
        .iter()
        .filter(|c| c.attempt_id == att.id)
        .max_by_key(|c| c.version)
    {
        return match latest.state.as_str() {
            "succeeded" => sp_workflow::jobs::AttemptState::Succeeded,
            "failed" => sp_workflow::jobs::AttemptState::Failed,
            "cancelled" => sp_workflow::jobs::AttemptState::Cancelled,
            _ => att.effective_state(),
        };
    }
    att.effective_state()
}

struct JobEvalWire {
    health_json: serde_json::Value,
    observer_json: serde_json::Value,
    sections_json: serde_json::Value,
    health_complete: bool,
}

fn evaluate_job_health_wire(
    state: &JobState,
    meta: Option<&StoredJobDefinitionMeta>,
    _def: Option<&JobDefinition>,
    obs: Option<&StoredJobObserverEvidence>,
    corrs: &[StoredAttemptCorrection],
    now_ns: i64,
) -> JobEvalWire {
    let scheduled = meta.is_some_and(|m| m.cron.is_some());
    let stale_after_ns = meta
        .map(|m| {
            if m.observer_stale_after_ns > 0 {
                m.observer_stale_after_ns
            } else {
                600_000_000_000
            }
        })
        .unwrap_or(600_000_000_000);
    let grace_ns = meta
        .map(|m| {
            if m.grace_ns > 0 {
                m.grace_ns
            } else {
                DEFAULT_GRACE_NS
            }
        })
        .unwrap_or(DEFAULT_GRACE_NS);
    let def_rev = meta.map_or(0u64, |m| m.revision);

    let (et, stale, obs_wire_opt, obs_state_str) = if let Some(o) = obs {
        let is_stale =
            now_ns > o.observed_at_ns && now_ns.saturating_sub(o.observed_at_ns) > stale_after_ns;
        let wire = serde_json::json!({
            "observer": o.observer,
            "observed_at_ns": format_canonical_i64(o.observed_at_ns),
            "complete_through_ns": format_canonical_i64(o.complete_through_ns),
            "healthy": o.healthy,
            "stale": is_stale,
        });
        let st_s = if !o.healthy {
            "unhealthy"
        } else if is_stale {
            "stale"
        } else {
            "fresh"
        };
        (o.observed_at_ns, is_stale, Some(wire), st_s)
    } else {
        (now_ns, false, None, "none")
    };

    let mut observer_json = serde_json::json!({
        "state": obs_state_str,
        "expected_schedule": scheduled,
    });
    if let Some(ref ow) = obs_wire_opt {
        observer_json["evidence"] = ow.clone();
    }

    let latest_run = state.runs.values().max_by(|a, b| {
        a.started_ns
            .cmp(&b.started_ns)
            .then_with(|| a.id.cmp(&b.id))
    });
    let latest_run_order_ns = latest_run.map(|r| {
        parse_go_occurrence_key(&r.schedule_key)
            .map(|(at, _)| at)
            .or(r.scheduled_at_ns)
            .unwrap_or(r.started_ns)
    });

    let mut reasons: BTreeSet<&'static str> = BTreeSet::new();
    let mut evidence = serde_json::Map::new();
    if def_rev > 0 {
        evidence.insert(
            "definition_revision".to_owned(),
            serde_json::Value::String(format_canonical_u64(def_rev)),
        );
    }
    if let Some(ref ow) = obs_wire_opt {
        evidence.insert("observer".to_owned(), ow.clone());
    }

    let mut blocking = false;
    let mut incomplete = false;
    let mut used_expected = false;
    let mut status_str = "unknown";
    let mut expected_at_opt: Option<i64> = None;

    if scheduled
        && let Some(m) = meta
        && let Some(ref cron_expr) = m.cron
        && let Some(o) = obs
    {
        let tz = m.timezone.as_deref().unwrap_or("UTC");
        let (occ_list, _) = cron_occurrences_and_skips(cron_expr, tz, m.effective_from_ns, et);
        let uncovered = |occ_at: i64| latest_run_order_ns.is_none_or(|lo| lo < occ_at);
        if let Some(p) = occ_list.last() {
            let c_opt = occ_list.iter().rev().find(|x| x.0 < p.0);
            if let Some(c) = c_opt
                && uncovered(c.0)
            {
                if o.complete_through_ns >= p.0 {
                    used_expected = true;
                    status_str = "missed";
                    reasons.insert("expected_run_not_started");
                    reasons.insert("occurrence_window_closed");
                    evidence.insert(
                        "occurrence".to_owned(),
                        serde_json::Value::String(c.2.clone()),
                    );
                    evidence.insert(
                        "expected_at_ns".to_owned(),
                        serde_json::Value::String(format_canonical_i64(c.0)),
                    );
                    evidence.insert(
                        "window_end_ns".to_owned(),
                        serde_json::Value::String(format_canonical_i64(p.0)),
                    );
                    expected_at_opt = Some(c.0);
                } else {
                    reasons.insert("absence_evidence_incomplete");
                    blocking = true;
                    incomplete = true;
                }
            }
            let through = p.0.saturating_add(grace_ns);
            if !used_expected && through <= et && uncovered(p.0) {
                if o.complete_through_ns >= through {
                    used_expected = true;
                    status_str = "late";
                    reasons.insert("expected_run_not_started");
                    evidence.insert(
                        "occurrence".to_owned(),
                        serde_json::Value::String(p.2.clone()),
                    );
                    evidence.insert(
                        "expected_at_ns".to_owned(),
                        serde_json::Value::String(format_canonical_i64(p.0)),
                    );
                    expected_at_opt = Some(p.0);
                } else {
                    reasons.insert("absence_evidence_incomplete");
                    blocking = true;
                    incomplete = true;
                }
            }
        }
    }

    if !used_expected {
        if let Some(run) = latest_run {
            if !run.schedule_key.is_empty() {
                evidence.insert(
                    "occurrence".to_owned(),
                    serde_json::Value::String(run.schedule_key.clone()),
                );
            }
            evidence.insert("run".to_owned(), serde_json::Value::String(run.id.clone()));
            if !run.final_attempt.is_empty() {
                evidence.insert(
                    "attempt".to_owned(),
                    serde_json::Value::String(run.final_attempt.clone()),
                );
            }
            evidence.insert(
                "attempt_count".to_owned(),
                serde_json::json!(run.attempts.len().max(1)),
            );
            if let Some(att) = state.attempts.get(&run.final_attempt) {
                let eff_state = attempt_effective_state(att, corrs);
                let has_corr = corrs.iter().any(|c| c.attempt_id == att.id);
                if has_corr {
                    reasons.insert("attempt_corrected");
                }
                let eff_str = match eff_state {
                    sp_workflow::jobs::AttemptState::Started => {
                        status_str = "running";
                        reasons.insert("attempt_running");
                        "started"
                    }
                    sp_workflow::jobs::AttemptState::Succeeded => {
                        status_str = "succeeded";
                        reasons.insert("attempt_succeeded");
                        "succeeded"
                    }
                    sp_workflow::jobs::AttemptState::Failed => {
                        status_str = "failed";
                        reasons.insert("attempt_failed");
                        "failed"
                    }
                    sp_workflow::jobs::AttemptState::Cancelled => {
                        status_str = "cancelled";
                        reasons.insert("attempt_cancelled");
                        "cancelled"
                    }
                };
                evidence.insert(
                    "attempt_state".to_owned(),
                    serde_json::Value::String(eff_str.to_owned()),
                );
                if let Some(ref ct) = att.cause_trace {
                    evidence.insert(
                        "cause_trace".to_owned(),
                        serde_json::Value::String(ct.clone()),
                    );
                }
                if let Some(ref ce) = att.cause_error {
                    evidence.insert(
                        "cause_error".to_owned(),
                        serde_json::Value::String(ce.clone()),
                    );
                }
            }
        } else {
            status_str = "unknown";
            reasons.insert("no_evidence");
            incomplete = true;
        }
    }

    if scheduled {
        match obs {
            None => {
                reasons.insert("no_schedule_observer");
                blocking = true;
                incomplete = true;
            }
            Some(o) if !o.healthy => {
                reasons.insert("schedule_observer_unhealthy");
                blocking = true;
                incomplete = true;
            }
            Some(_) if stale => {
                reasons.insert("schedule_observer_stale");
                blocking = true;
                incomplete = true;
            }
            Some(_) => {}
        }
    }

    if (status_str == "succeeded" || status_str == "running") && blocking {
        status_str = "unknown";
    }

    if scheduled
        && let Some(m) = meta
        && let Some(ref cron_expr) = m.cron
        && obs.is_some()
    {
        let tz = m.timezone.as_deref().unwrap_or("UTC");
        let lo = expected_at_opt
            .or(latest_run_order_ns)
            .unwrap_or_else(|| et.saturating_sub(48 * 3600 * 1_000_000_000))
            .max(m.effective_from_ns)
            .max(et.saturating_sub(7 * 86_400 * 1_000_000_000));
        let (_, mut skipped) = cron_occurrences_and_skips(cron_expr, tz, lo, et);
        skipped.truncate(8);
        if !skipped.is_empty() {
            evidence.insert(
                "skipped_local_times".to_owned(),
                serde_json::Value::Array(
                    skipped.into_iter().map(serde_json::Value::String).collect(),
                ),
            );
            reasons.insert("nonexistent_local_time_skipped");
        }
    }

    let complete = !incomplete;
    let reasons_vec: Vec<serde_json::Value> = reasons
        .into_iter()
        .map(|r| serde_json::Value::String(r.to_owned()))
        .collect();
    let health_json = serde_json::json!({
        "status": status_str,
        "as_of_ns": format_canonical_i64(et),
        "complete": complete,
        "reasons": reasons_vec,
        "evidence": serde_json::Value::Object(evidence),
    });

    let health_sec = if complete {
        serde_json::json!({ "name": "health", "state": "ready" })
    } else {
        serde_json::json!({
            "name": "health",
            "state": "incomplete",
            "reason": "job_evidence_incomplete",
        })
    };
    let observer_sec = if !scheduled {
        serde_json::json!({ "name": "observer", "state": "ready" })
    } else if obs_state_str == "none" {
        serde_json::json!({
            "name": "observer",
            "state": "not_available",
            "reason": "no_schedule_observer",
        })
    } else if obs_state_str == "stale" || obs_state_str == "unhealthy" {
        serde_json::json!({
            "name": "observer",
            "state": "stale",
            "reason": "schedule_observer_stale",
        })
    } else {
        serde_json::json!({ "name": "observer", "state": "ready" })
    };
    let sections_json = serde_json::json!([
        { "name": "attempts", "state": "ready" },
        health_sec,
        observer_sec,
        { "name": "loss", "state": "ready" },
    ]);

    JobEvalWire {
        health_json,
        observer_json,
        sections_json,
        health_complete: complete,
    }
}

fn parse_go_occurrence_key(key: &str) -> Option<(i64, u8)> {
    // Format: "s.<scheduled_utc_ns>.f<fold>.<8-hex>"
    let rest = key.strip_prefix("s.")?;
    let (ns_s, after_ns) = rest.split_once(".f")?;
    let (fold_s, _) = after_ns.split_once('.')?;
    let ns = parse_canonical_i64(ns_s).ok()?;
    let fold = match fold_s {
        "0" => 0u8,
        "1" => 1u8,
        _ => return None,
    };
    Some((ns, fold))
}

fn job_run_end_ns(state: &JobState, run: &sp_workflow::jobs::JobRun) -> i64 {
    let mut end = run.started_ns;
    for aid in &run.attempts {
        if let Some(a) = state.attempts.get(aid) {
            if let Some(term) = a.terminal {
                end = end.max(term.at_ns);
            }
            end = end.max(a.observed_ns);
        }
    }
    end
}

fn job_run_to_wire_json(
    state: &JobState,
    run: &sp_workflow::jobs::JobRun,
    all_runs: &[&sp_workflow::jobs::JobRun],
    basis_run_id: Option<&str>,
    latest_occurrence: Option<&str>,
    include_attempts: bool,
    att_corrs: &[StoredAttemptCorrection],
) -> serde_json::Value {
    let mut att_list: Vec<&sp_workflow::jobs::Attempt> = run
        .attempts
        .iter()
        .filter_map(|aid| state.attempts.get(aid))
        .collect();
    att_list.sort_by_key(|a| a.ordinal);
    let failed_count = att_list
        .iter()
        .filter(|a| {
            attempt_effective_state(a, att_corrs) == sp_workflow::jobs::AttemptState::Failed
        })
        .count();
    let final_att = att_list.last().copied();
    let final_state = final_att
        .map(|a| attempt_effective_state(a, att_corrs))
        .unwrap_or(sp_workflow::jobs::AttemptState::Started);
    let prior_failed = att_list
        .len()
        .checked_sub(1)
        .map(|n| {
            att_list[..n].iter().any(|a| {
                attempt_effective_state(a, att_corrs) == sp_workflow::jobs::AttemptState::Failed
            })
        })
        .unwrap_or(false);
    let recovered = final_state == sp_workflow::jobs::AttemptState::Succeeded && prior_failed;
    let status_str = if recovered {
        "recovered"
    } else {
        match final_state {
            sp_workflow::jobs::AttemptState::Started => "running",
            sp_workflow::jobs::AttemptState::Succeeded => "succeeded",
            sp_workflow::jobs::AttemptState::Failed => "failed",
            sp_workflow::jobs::AttemptState::Cancelled => "cancelled",
        }
    };
    let parsed_occ = parse_go_occurrence_key(&run.schedule_key);
    let (occ_scheduled, occ_at_ns, occ_fold) = match (run.scheduled_at_ns, parsed_occ) {
        (Some(at), _) => (true, Some(at), 0u8),
        (None, Some((at, fold))) => (true, Some(at), fold),
        (None, None) => (false, None, 0u8),
    };
    let mut occ_obj = serde_json::json!({
        "key": if run.schedule_key.is_empty() { run.id.clone() } else { run.schedule_key.clone() },
        "scheduled": occ_scheduled,
        "fold": occ_fold,
    });
    if let Some(at_ns) = occ_at_ns {
        occ_obj["at_ns"] = serde_json::Value::String(format_canonical_i64(at_ns));
    }
    let my_end = job_run_end_ns(state, run);
    let mut overlap_ids: Vec<String> = all_runs
        .iter()
        .filter(|other| {
            if other.id == run.id {
                return false;
            }
            let other_end = job_run_end_ns(state, other);
            run.started_ns < other_end && other.started_ns < my_end
        })
        .map(|other| other.id.clone())
        .collect();
    overlap_ids.sort();
    overlap_ids.dedup();
    let overlap_count = overlap_ids.len();
    let overlaps_shown: Vec<String> = overlap_ids.into_iter().take(8).collect();
    let final_attempt_id = final_att
        .map(|a| a.id.clone())
        .unwrap_or_else(|| run.final_attempt.clone());
    let mut obj = serde_json::json!({
        "id": run.id,
        "status": status_str,
        "recovered": recovered,
        "first_started_ns": format_canonical_i64(run.started_ns),
        "final_attempt": final_attempt_id,
        "basis_of_health": basis_run_id == Some(run.id.as_str()),
        "attempt_count": att_list.len().max(1),
        "failed_attempts": failed_count,
        "overlap_count": overlap_count,
        "overlaps": overlaps_shown,
        "occurrence": occ_obj,
    });
    if let Some(lo) = latest_occurrence
        && lo != run.schedule_key
        && !run.schedule_key.is_empty()
    {
        obj["superseded_by"] = serde_json::Value::String(lo.to_owned());
    }
    if include_attempts {
        let last_id = final_attempt_id.as_str();
        let atts_wire: Vec<serde_json::Value> = att_list
            .iter()
            .map(|a| {
                let eff_str = match attempt_effective_state(a, att_corrs) {
                    sp_workflow::jobs::AttemptState::Started => "started",
                    sp_workflow::jobs::AttemptState::Succeeded => "succeeded",
                    sp_workflow::jobs::AttemptState::Failed => "failed",
                    sp_workflow::jobs::AttemptState::Cancelled => "cancelled",
                };
                let after_newer = a.terminal.is_some_and(|term| {
                    all_runs.iter().any(|other| {
                        other.id != run.id
                            && other.started_ns > run.started_ns
                            && term.at_ns > other.started_ns
                    })
                });
                let mut my_corrs: Vec<&StoredAttemptCorrection> =
                    att_corrs.iter().filter(|c| c.attempt_id == a.id).collect();
                my_corrs.sort_by_key(|c| c.version);
                let corrs_wire: Vec<serde_json::Value> = my_corrs
                    .into_iter()
                    .map(|c| {
                        serde_json::json!({
                            "version": format_canonical_u64(c.version),
                            "state": c.state,
                            "reason": c.reason,
                            "actor": c.actor,
                            "at_ns": format_canonical_i64(c.at_ns),
                            "command": c.command,
                        })
                    })
                    .collect();
                let mut ao = serde_json::json!({
                    "id": a.id,
                    "ordinal": format_canonical_u64(u64::from(a.ordinal.max(1))),
                    "started": a.started,
                    "observed_ns": format_canonical_i64(a.observed_ns),
                    "effective": eff_str,
                    "final": a.id == last_id,
                    "after_newer_occurrence": after_newer,
                    "events_accepted": a.events.len().max(1),
                    "corrections": corrs_wire,
                });
                if let Some(term) = a.terminal {
                    let t_str = match term.state {
                        sp_workflow::jobs::AttemptState::Succeeded => "succeeded",
                        sp_workflow::jobs::AttemptState::Failed => "failed",
                        sp_workflow::jobs::AttemptState::Cancelled => "cancelled",
                        sp_workflow::jobs::AttemptState::Started => "failed",
                    };
                    ao["terminal"] = serde_json::json!({
                        "state": t_str,
                        "at_ns": format_canonical_i64(term.at_ns),
                    });
                }
                if let Some(ref ct) = a.cause_trace {
                    ao["cause_trace"] = serde_json::Value::String(ct.clone());
                }
                if let Some(ref ce) = a.cause_error {
                    ao["cause_error"] = serde_json::Value::String(ce.clone());
                }
                ao
            })
            .collect();
        obj["attempts"] = serde_json::Value::Array(atts_wire);
    }
    obj
}

fn clock_domain_to_wire_json(d: &sp_model::ClockDomain) -> serde_json::Value {
    match d {
        sp_model::ClockDomain::WallUnixNs => serde_json::json!({ "kind": "wall_unix_ns" }),
        sp_model::ClockDomain::HostMonotonic { host } => serde_json::json!({
            "host": host.to_string(),
        }),
        sp_model::ClockDomain::BootMonotonic { host, boot } => serde_json::json!({
            "host": host.to_string(),
            "boot": boot.to_string(),
        }),
        sp_model::ClockDomain::RuntimeMonotonic {
            host,
            boot,
            runtime,
        } => serde_json::json!({
            "host": host.to_string(),
            "boot": boot.to_string(),
            "runtime": runtime.to_string(),
        }),
    }
}

fn profile_view_to_wire_json(v: &sp_artifacts::profiles::ProfileView) -> serde_json::Value {
    let frames: Vec<serde_json::Value> = v
        .frames
        .iter()
        .map(|f| {
            serde_json::json!({
                "module_id": f.module_id,
                "function": f.function,
                "artifact_id": f.artifact_id,
                "offset": format_canonical_u64(f.offset),
                "reason": f.reason.as_deref().unwrap_or(""),
            })
        })
        .collect();
    let stacks: Vec<serde_json::Value> = v
        .stacks
        .iter()
        .map(|s| serde_json::json!({ "frames": s.frames }))
        .collect();
    let samples: Vec<serde_json::Value> = v
        .samples
        .iter()
        .map(|s| {
            let thread_dec = if parse_canonical_u64(&s.thread).is_ok() {
                s.thread.clone()
            } else {
                "0".to_owned()
            };
            let mut so = serde_json::json!({
                "at_ns": format_canonical_u64(u64::try_from(s.at_ns.max(0)).unwrap_or(0)),
                "stack": s.stack,
                "count": format_canonical_u64(s.count.max(1)),
                "thread": thread_dec,
            });
            if let Some(ref ns) = s.native {
                so["native"] = serde_json::json!({
                    "task": {
                        "boot_id": ns.task.boot_id.to_string(),
                        "pid_namespace": format_canonical_u64(ns.task.pid_namespace),
                        "tgid": ns.task.tgid,
                        "tid": ns.task.tid,
                        "process_start_ns": format_canonical_u64(ns.task.process_start_ns),
                        "generation": format_canonical_u64(ns.task.generation),
                    },
                    "method": ns.method,
                    "unit": ns.unit,
                    "requested_hz": ns.requested_hz,
                    "period": format_canonical_u64(ns.period),
                });
            }
            so
        })
        .collect();
    let intervals: Vec<serde_json::Value> = v
        .intervals
        .iter()
        .map(|iv| {
            serde_json::json!({
                "start_ns": format_canonical_u64(u64::try_from(iv.start_ns.max(0)).unwrap_or(0)),
                "end_ns": format_canonical_u64(u64::try_from(iv.end_ns.max(iv.start_ns).max(0)).unwrap_or(0)),
                "stack": iv.stack.unwrap_or(0),
                "kind": iv.kind,
                "thread": "0",
                "censored": false,
                "correction": iv.correction,
            })
        })
        .collect();
    let capabilities: Vec<serde_json::Value> = v
        .capabilities
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id.to_string(),
                "value": {
                    "runtime": c.value.runtime,
                    "version": c.value.version,
                    "build": c.value.build_id.to_string(),
                    "os": c.value.os,
                    "arch": c.value.arch,
                    "signal": c.value.signal.as_str(),
                    "method": c.value.method,
                    "status": c.value.status.as_str(),
                    "reason": c.value.reason_code,
                    "coverage": {
                        "frames": c.value.frame_coverage,
                        "threads": c.value.thread_coverage,
                        "workers": "none",
                        "tasks": "unknown",
                    },
                    "clock_domain": clock_domain_to_wire_json(&c.value.clock_domain),
                    "expires_ns": format_canonical_i64(c.value.expires_ns),
                }
            })
        })
        .collect();
    let watermarks: Vec<serde_json::Value> = v
        .watermarks
        .iter()
        .map(|w| {
            serde_json::json!({
                "group": w.group.to_string(),
                "index": format_canonical_u64(w.index),
            })
        })
        .collect();
    let mut obj = serde_json::json!({
        "profile_id": v.profile_id.to_string(),
        "project_id": v.project_id.to_string(),
        "process_id": v.process_id.to_string(),
        "method": v.method,
        "units": v.units,
        "clock": {
            "wall_ns": format_canonical_i64(v.clock.wall_ns),
            "mono_ns": format_canonical_u64(v.clock.mono_ns),
            "uncertainty_ns": format_canonical_u64(v.clock.uncertainty_ns),
            "domain": clock_domain_to_wire_json(&v.clock.domain),
        },
        "frames": frames,
        "stacks": stacks,
        "samples": samples,
        "intervals": intervals,
        "capabilities": capabilities,
        "loss": [],
        "loss_count": format_canonical_u64(v.loss_count),
        "truncated": v.truncated,
        "links": [],
        "watermarks": watermarks,
        "completeness": v.completeness,
        "reasons": v.reasons,
    });
    if let Some(ref nd) = v.native_domain {
        obj["native_domain"] = serde_json::json!({
            "host_id": nd.host_id.to_string(),
            "boot_id": nd.boot_id.to_string(),
        });
    }
    if !v.native_loss.is_empty() {
        obj["native_loss"] = serde_json::Value::Array(
            v.native_loss
                .iter()
                .map(|l| {
                    serde_json::json!({
                        "at_ns": format_canonical_u64(l.at_ns),
                        "cpu": l.cpu,
                        "count": format_canonical_u64(l.count),
                        "reason": l.reason,
                    })
                })
                .collect(),
        );
    }
    if let Some(b) = v.blocked_ns {
        obj["blocked_ns"] = serde_json::Value::String(format_canonical_u64(b));
    }
    if let Some(r) = v.runnable_ns {
        obj["runnable_ns"] = serde_json::Value::String(format_canonical_u64(r));
    }
    if let Some(u) = v.unknown_ns {
        obj["unknown_ns"] = serde_json::Value::String(format_canonical_u64(u));
    }
    if let Some(ref nc) = v.next_cursor {
        obj["next_cursor"] = serde_json::Value::String(nc.clone());
    }
    obj
}

fn export_row_to_union_json(
    signal: Signal,
    row: &sp_replica::engine::ScannedRow,
    allow_restricted_raw: bool,
) -> Option<(i64, serde_json::Value)> {
    let mut union = serde_json::json!({
        "Metric": null,
        "Log": null,
        "Span": null,
        "Error": null,
        "JobAttempt": null,
        "Replay": null,
        "Profile": null,
        "Capability": null,
        "Loss": null,
        "Condition": null,
    });
    match &row.record.payload {
        sp_model::Payload::Body(bytes) => {
            let rec_val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
            let mut payload = rec_val
                .get("payload")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let mut time_ns_out = row.time_ns;
            match signal {
                Signal::Log => {
                    let is_raw = payload
                        .get("source_class")
                        .and_then(serde_json::Value::as_str)
                        == Some("restricted_raw");
                    if is_raw && !allow_restricted_raw {
                        return None;
                    }
                    if let Some(ts) = payload
                        .get("timestamp_ns")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|s| parse_canonical_i64(s).ok())
                    {
                        time_ns_out = ts;
                    }
                    union["Log"] = payload;
                }
                Signal::Span => {
                    if let Some(obj) = payload.as_object_mut() {
                        if !obj.contains_key("parent_id") {
                            let pid = obj
                                .remove("parent_span_id")
                                .unwrap_or(serde_json::Value::Null);
                            obj.insert("parent_id".to_owned(), pid);
                        }
                        if !obj.contains_key("span_kind")
                            && let Some(k) = obj.remove("kind")
                        {
                            obj.insert("span_kind".to_owned(), k);
                        }
                        if !obj.contains_key("dependency_alias") {
                            obj.insert(
                                "dependency_alias".to_owned(),
                                serde_json::Value::String(String::new()),
                            );
                        }
                        if !obj.contains_key("links") {
                            obj.insert("links".to_owned(), serde_json::json!([]));
                        }
                    }
                    union["Span"] = payload;
                }
                Signal::Error => union["Error"] = payload,
                Signal::JobAttempt => union["JobAttempt"] = payload,
                Signal::ReplayChunk => union["Replay"] = payload,
                Signal::ProfileChunk => union["Profile"] = payload,
                Signal::Capability => {
                    if let Some(obj) = payload.as_object_mut()
                        && !obj.contains_key("reason")
                        && obj.get("status").and_then(serde_json::Value::as_str)
                            == Some("supported")
                    {
                        obj.insert(
                            "reason".to_owned(),
                            serde_json::Value::String("ok".to_owned()),
                        );
                    }
                    union["Capability"] = payload;
                }
                Signal::Loss => union["Loss"] = payload,
                Signal::Condition => union["Condition"] = payload,
                Signal::Metric => union["Metric"] = payload,
            }
            Some((time_ns_out, union))
        }
        sp_model::Payload::Sample(val) => {
            let owner: serde_json::Value = serde_json::from_slice(&row.record.owner_key)
                .unwrap_or_else(|_| serde_json::json!({}));
            let sample_val = match val {
                sp_model::Value::Float { bits } => serde_json::json!(format!("{bits:016x}")),
                sp_model::Value::Count(c) => serde_json::json!(format_canonical_u64(*c)),
                sp_model::Value::Histogram(_) => serde_json::json!("histogram"),
            };
            union["Metric"] = serde_json::json!({
                "name": owner.get("name").cloned().unwrap_or_else(|| serde_json::json!("")),
                "labels": owner.get("labels").cloned().unwrap_or_else(|| serde_json::json!([])),
                "value": sample_val,
            });
            Some((row.time_ns, union))
        }
    }
}
