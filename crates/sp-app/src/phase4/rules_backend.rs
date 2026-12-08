// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production [`sp_httpapi::RulesBackend`] backed by real Phase 4 `sp-rules` validation +
//! `sp-query` expression parsing/type-checking + durable `ControlDomain` `RulesLedger` storage.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use serde::{Deserialize, Serialize};
use sp_auth::Permission;
use sp_control::command::{Body, CommandScope, Precondition};
use sp_control::rules_ledger::RuleKind as ControlRuleKind;
use sp_durablefs::DurableDisk;
use sp_httpapi::backends::{AuthContext, BoxFuture, CallerIdentity, RulesBackend, RulesRequest};
use sp_httpapi::fault_table::HttpFault;
use sp_model::{
    Cause, InvalidReason, format_canonical_i64, format_canonical_u64, parse_canonical_i64,
    parse_canonical_u64,
};
use sp_query::{logql, promql};
use sp_rules::valid_severity;

use crate::node::AppCore;
use crate::phase4::query_backend::map_query_err;
use crate::phase4::{pinned_profile_registry, replay_rule_window};
use crate::phase5::{authorize_caller_scope, caller_is_org_admin, parse_id};

const MAX_RULE_SECONDS: u32 = 30 * 24 * 3600;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleLabelDto {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredRuleSpec {
    pub kind: String,
    pub profile: String,
    pub feature_set: String,
    pub expression: String,
    pub interval_seconds: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub for_seconds: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub recovery_hold_seconds: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub missing_data: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub severity: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub record_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<RuleLabelDto>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredRuleEntry {
    pub rule_id: String,
    pub revision: u64,
    pub version: u64,
    pub retired: bool,
    pub created_ns: i64,
    pub updated_ns: i64,
    pub rule: StoredRuleSpec,
    #[serde(default)]
    pub commands: BTreeMap<String, u64>,
}

impl StoredRuleEntry {
    fn to_wire_view(&self) -> serde_json::Value {
        serde_json::json!({
            "rule_id": self.rule_id,
            "revision": format_canonical_u64(self.revision),
            "version": format_canonical_u64(self.version),
            "retired": self.retired,
            "created_ns": format_canonical_i64(self.created_ns),
            "updated_ns": format_canonical_i64(self.updated_ns),
            "rule": self.rule,
        })
    }
}

/// Production Phase 4 [`RulesBackend`] mounted on [`AppCore`].
pub struct AppRulesBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> AppRulesBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        Self { core }
    }
}

impl<D> RulesBackend for AppRulesBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn handle_rules<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: RulesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            // Reject legacy untyped `payload` envelope (matches Go `/api/v1/rules` strict schema).
            if !req.payload.is_null() {
                return Err(HttpFault::BadRequest("invalid"));
            }
            let org = parse_id(&req.org)?;
            let proj_s = req
                .project
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let project = parse_id(proj_s)?;
            let is_org_admin = caller_is_org_admin(&self.core, caller, org);
            let prefix = format!("p4/rule/{org}/{project}/");

            match req.action.as_str() {
                "list" => {
                    if !is_org_admin {
                        let _ = authorize_caller_scope(
                            &self.core,
                            caller,
                            org,
                            project,
                            Permission::TelemetryRead,
                        )?;
                    }
                    let mut entries: Vec<StoredRuleEntry> = self
                        .core
                        .phase4
                        .rules
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .map(|(_, v)| v.clone())
                        .collect();
                    entries.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
                    let rules_json: Vec<serde_json::Value> =
                        entries.iter().map(StoredRuleEntry::to_wire_view).collect();
                    let registry = pinned_profile_registry();
                    let profiles: Vec<serde_json::Value> = registry
                        .profiles()
                        .into_iter()
                        .map(|p| {
                            let sets: Vec<String> =
                                p.feature_sets.into_iter().map(|s| s.id).collect();
                            serde_json::json!({
                                "id": p.id,
                                "feature_sets": sets,
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({
                        "org": org.to_string(),
                        "project_id": project.to_string(),
                        "can_author": is_org_admin,
                        "recording_available": true,
                        "profiles": profiles,
                        "rules": rules_json,
                    }))
                }
                "save" => {
                    if !is_org_admin {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let cmd_id_s = req
                        .command_id
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("command_id")
                                .and_then(serde_json::Value::as_str)
                        })
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let _ = parse_id(cmd_id_s)?;
                    let rule_id_s = req
                        .rule_id
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("rule_id")
                                .and_then(serde_json::Value::as_str)
                        })
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let rule_id = parse_id(rule_id_s)?;
                    let exp_rev_s = req
                        .expected_revision
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("expected_revision")
                                .and_then(serde_json::Value::as_str)
                        })
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let expected_rev = parse_canonical_u64(exp_rev_s)
                        .map_err(|_| HttpFault::BadRequest("rule_request_invalid"))?;
                    let reason = req
                        .reason
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("reason")
                                .and_then(serde_json::Value::as_str)
                        })
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    if reason.len() > 512 {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }
                    let rule_val = req
                        .rule
                        .as_ref()
                        .or_else(|| req.payload.get("rule"))
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let mut spec: StoredRuleSpec = serde_json::from_value(rule_val.clone())
                        .map_err(|_| HttpFault::BadRequest("rule_request_invalid"))?;
                    if spec.interval_seconds == 0
                        || spec.interval_seconds > MAX_RULE_SECONDS
                        || spec.for_seconds > MAX_RULE_SECONDS
                        || spec.recovery_hold_seconds > MAX_RULE_SECONDS
                        || spec.labels.len() > 64
                        || spec.expression.trim().is_empty()
                    {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }
                    if spec.kind != "alert" && spec.kind != "recording" {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }
                    if spec.kind == "alert" {
                        if spec.severity.is_empty() {
                            spec.severity = "minor".to_owned();
                        }
                        if !valid_severity(&spec.severity) {
                            return Err(HttpFault::BadRequest("rule_request_invalid"));
                        }
                        if spec.missing_data.is_empty() {
                            spec.missing_data = "unknown".to_owned();
                        }
                        if !matches!(
                            spec.missing_data.as_str(),
                            "unknown" | "ok" | "alerting" | "keep_last"
                        ) {
                            return Err(HttpFault::BadRequest("rule_request_invalid"));
                        }
                    } else if spec.record_name.trim().is_empty() {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }

                    // Validate profile + feature_set AND parse/type-check expression BEFORE commit!
                    let registry = pinned_profile_registry();
                    if spec.feature_set.is_empty() {
                        spec.feature_set = registry
                            .default_feature_set_id(&spec.profile)
                            .map_err(map_query_err)?;
                    }
                    let profile = registry
                        .resolve(&spec.profile, &spec.feature_set)
                        .map_err(map_query_err)?;
                    if profile.id.starts_with("promql-") {
                        let ast =
                            promql::parse(&spec.expression, &profile).map_err(map_query_err)?;
                        let _ = promql::check(&ast, &profile).map_err(map_query_err)?;
                    } else if profile.id.starts_with("logql-") {
                        let ast = logql::parse(&spec.expression, &profile).map_err(|e| {
                            map_query_err(sp_query::syntax::QueryError::Language(e))
                        })?;
                        let _ = logql::check(&ast, &profile).map_err(map_query_err)?;
                    } else {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }
                    spec.labels.sort_by(|a, b| a.name.cmp(&b.name));

                    let key = format!("{prefix}{rule_id}");
                    let existing_opt: Option<StoredRuleEntry> = self
                        .core
                        .phase4
                        .rules
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .cloned();
                    if let Some(ref ex) = existing_opt
                        && ex.commands.contains_key(cmd_id_s)
                    {
                        return Ok(serde_json::json!({
                            "state": "committed",
                            "rule": ex.to_wire_view(),
                        }));
                    }
                    let cur_rev = existing_opt.as_ref().map_or(0, |e| e.revision);
                    if cur_rev != expected_rev {
                        return Err(HttpFault::VersionConflict {
                            detail: "rule_revision_conflict",
                            current_version: cur_rev,
                        });
                    }
                    let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
                    let next_rev = cur_rev.saturating_add(1);
                    let next_ver = existing_opt
                        .as_ref()
                        .map_or(1, |e| e.version.saturating_add(1));
                    let mut commands = existing_opt
                        .as_ref()
                        .map(|e| e.commands.clone())
                        .unwrap_or_default();
                    commands.insert(cmd_id_s.to_owned(), next_rev);
                    let entry = StoredRuleEntry {
                        rule_id: rule_id.to_string(),
                        revision: next_rev,
                        version: next_ver,
                        retired: false,
                        created_ns: existing_opt.as_ref().map_or(now_ns, |e| e.created_ns),
                        updated_ns: now_ns,
                        rule: spec.clone(),
                        commands,
                    };

                    let ctl_kind = if spec.kind == "recording" {
                        ControlRuleKind::Recording
                    } else {
                        ControlRuleKind::Alert
                    };
                    let labels_kv: Vec<(String, String)> = spec
                        .labels
                        .iter()
                        .map(|l| (l.name.clone(), l.value.clone()))
                        .collect();
                    let _ = self.core.commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::UpsertRule {
                            org,
                            project,
                            rule_id,
                            kind: ctl_kind,
                            name: if !spec.record_name.is_empty() {
                                spec.record_name.clone()
                            } else {
                                format!("rule-{}", &rule_id.to_string()[..8])
                            },
                            profile: spec.profile.clone(),
                            expr: spec.expression.clone(),
                            interval_ns: i64::from(spec.interval_seconds) * 1_000_000_000,
                            for_duration_ns: i64::from(spec.for_seconds) * 1_000_000_000,
                            keep_firing_for_ns: i64::from(spec.recovery_hold_seconds)
                                * 1_000_000_000,
                            allow_partial: false,
                            enabled: true,
                            labels: labels_kv,
                            annotations: Vec::new(),
                        },
                    );
                    self.core
                        .phase4
                        .rules
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, entry.clone());
                    self.core.phase4.persist_rules();
                    Ok(serde_json::json!({
                        "state": "committed",
                        "rule": entry.to_wire_view(),
                    }))
                }
                "retire" => {
                    if !is_org_admin {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let cmd_id_s = req
                        .command_id
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("command_id")
                                .and_then(serde_json::Value::as_str)
                        })
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let _ = parse_id(cmd_id_s)?;
                    let rule_id_s = req
                        .rule_id
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("rule_id")
                                .and_then(serde_json::Value::as_str)
                        })
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let rule_id = parse_id(rule_id_s)?;
                    let exp_rev_s = req
                        .expected_revision
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("expected_revision")
                                .and_then(serde_json::Value::as_str)
                        })
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let expected_rev = parse_canonical_u64(exp_rev_s)
                        .map_err(|_| HttpFault::BadRequest("rule_request_invalid"))?;
                    let reason = req
                        .reason
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("reason")
                                .and_then(serde_json::Value::as_str)
                        })
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    if reason.len() > 512 {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }
                    let key = format!("{prefix}{rule_id}");
                    let existing_opt: Option<StoredRuleEntry> = self
                        .core
                        .phase4
                        .rules
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .cloned();
                    let Some(mut entry) = existing_opt else {
                        return Err(HttpFault::from(Cause::NotFound));
                    };
                    if entry.commands.contains_key(cmd_id_s) {
                        return Ok(serde_json::json!({
                            "state": "committed",
                            "rule": entry.to_wire_view(),
                        }));
                    }
                    if entry.revision != expected_rev {
                        return Err(HttpFault::VersionConflict {
                            detail: "rule_revision_conflict",
                            current_version: entry.revision,
                        });
                    }
                    let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
                    entry.retired = true;
                    entry.revision = entry.revision.saturating_add(1);
                    entry.updated_ns = now_ns;
                    entry.commands.insert(cmd_id_s.to_owned(), entry.revision);
                    let ctl_kind = if entry.rule.kind == "recording" {
                        ControlRuleKind::Recording
                    } else {
                        ControlRuleKind::Alert
                    };
                    let labels_kv: Vec<(String, String)> = entry
                        .rule
                        .labels
                        .iter()
                        .map(|l| (l.name.clone(), l.value.clone()))
                        .collect();
                    let _ = self.core.commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::UpsertRule {
                            org,
                            project,
                            rule_id,
                            kind: ctl_kind,
                            name: if !entry.rule.record_name.is_empty() {
                                entry.rule.record_name.clone()
                            } else {
                                format!("rule-{}", &rule_id.to_string()[..8])
                            },
                            profile: entry.rule.profile.clone(),
                            expr: entry.rule.expression.clone(),
                            interval_ns: i64::from(entry.rule.interval_seconds) * 1_000_000_000,
                            for_duration_ns: i64::from(entry.rule.for_seconds) * 1_000_000_000,
                            keep_firing_for_ns: i64::from(entry.rule.recovery_hold_seconds)
                                * 1_000_000_000,
                            allow_partial: false,
                            enabled: false,
                            labels: labels_kv,
                            annotations: Vec::new(),
                        },
                    );
                    self.core
                        .phase4
                        .rules
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, entry.clone());
                    self.core.phase4.persist_rules();
                    Ok(serde_json::json!({
                        "state": "committed",
                        "rule": entry.to_wire_view(),
                    }))
                }
                "replay" => {
                    if !is_org_admin {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let rule_id_s = req
                        .rule_id
                        .as_deref()
                        .or_else(|| {
                            req.payload
                                .get("rule_id")
                                .and_then(serde_json::Value::as_str)
                        })
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let rule_id = parse_id(rule_id_s)?;
                    let replay_obj = req
                        .replay
                        .as_ref()
                        .or_else(|| req.payload.get("replay"))
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let from_s = replay_obj
                        .get("from_ns")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let to_s = replay_obj
                        .get("to_ns")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(HttpFault::BadRequest("rule_request_invalid"))?;
                    let from_ns = parse_canonical_i64(from_s)
                        .map_err(|_| HttpFault::BadRequest("rule_request_invalid"))?;
                    let to_ns = parse_canonical_i64(to_s)
                        .map_err(|_| HttpFault::BadRequest("rule_request_invalid"))?;
                    if from_ns < 0 || to_ns < from_ns {
                        return Err(HttpFault::BadRequest("rule_request_invalid"));
                    }
                    let key = format!("{prefix}{rule_id}");
                    let entry = self
                        .core
                        .phase4
                        .rules
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
                    let evaluated =
                        replay_rule_window(&self.core, org, project, &entry, from_ns, to_ns)
                            .await?;
                    Ok(serde_json::json!({
                        "state": "committed",
                        "rule_id": rule_id.to_string(),
                        "from_ns": format_canonical_i64(from_ns),
                        "to_ns": format_canonical_i64(to_ns),
                        "evaluated_points": format_canonical_u64(evaluated as u64),
                    }))
                }
                _ => Err(HttpFault::BadRequest("rule_request_invalid")),
            }
        })
    }
}
