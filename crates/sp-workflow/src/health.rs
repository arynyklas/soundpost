// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Node readiness evaluation and service/environment health derivation from active source policies,
//! linked rules, and stored incidents/conditions (`O9-1`, `O11-1`, `O17-1`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::incidents::{ConditionState, HumanStatus, ImpactSeverity, IncidentState};

/// Closed set of safe unready reasons for unauthenticated node readiness routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnreadyReason {
    Starting,
    StartupHold,
    RestorePending,
    SchemaOld,
    SchemaNewer,
    SyncFailed,
    NoQuorum,
    ApplyLag,
    PolicyStale,
    DiskPressure,
    DiskUnknown,
    StateUnavailable,
    Unreachable,
}

/// Control-group election role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Leader,
    Follower,
}

/// Public readiness answer (`health.go` contract: unready carries only reason; ready carries
/// version, applied cursor, role, leader, and term).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readiness {
    pub ready: bool,
    pub reason: Option<UnreadyReason>,
    pub version: Option<String>,
    pub applied_index: Option<u64>,
    pub role: Option<NodeRole>,
    pub leader: Option<u64>,
    pub term: Option<u64>,
}

impl Readiness {
    pub fn unready(reason: UnreadyReason) -> Self {
        Self {
            ready: false,
            reason: Some(reason),
            version: None,
            applied_index: None,
            role: None,
            leader: None,
            term: None,
        }
    }

    pub fn ready(
        version: &str,
        applied_index: u64,
        role: NodeRole,
        leader: u64,
        term: u64,
    ) -> Self {
        Self {
            ready: true,
            reason: None,
            version: Some(version.to_owned()),
            applied_index: Some(applied_index),
            role: Some(role),
            leader: Some(leader),
            term: Some(term),
        }
    }
}

/// Local node health snapshot evaluated to produce `Readiness`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeHealthInput {
    pub started: bool,
    pub startup_hold: bool,
    pub restore_pending: bool,
    pub schema_status: SchemaStatus,
    pub sync_failed: bool,
    pub has_quorum: bool,
    pub apply_lag: u64,
    pub max_apply_lag: u64,
    pub policy_stale: bool,
    pub disk_status: DiskStatus,
    pub version: String,
    pub applied_index: u64,
    pub role: NodeRole,
    pub leader: u64,
    pub term: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaStatus {
    Current,
    Old,
    Newer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskStatus {
    Ok,
    Pressure,
    Unknown,
}

/// Evaluates real local node readiness from quorum, apply progress, disk pressure, policy fence,
/// and schema state.
pub fn evaluate_readiness(input: &NodeHealthInput) -> Readiness {
    if !input.started {
        return Readiness::unready(UnreadyReason::Starting);
    }
    if input.startup_hold {
        return Readiness::unready(UnreadyReason::StartupHold);
    }
    if input.restore_pending {
        return Readiness::unready(UnreadyReason::RestorePending);
    }
    match input.schema_status {
        SchemaStatus::Old => return Readiness::unready(UnreadyReason::SchemaOld),
        SchemaStatus::Newer => return Readiness::unready(UnreadyReason::SchemaNewer),
        SchemaStatus::Current => {}
    }
    if input.sync_failed {
        return Readiness::unready(UnreadyReason::SyncFailed);
    }
    if !input.has_quorum {
        return Readiness::unready(UnreadyReason::NoQuorum);
    }
    if input.apply_lag > input.max_apply_lag {
        return Readiness::unready(UnreadyReason::ApplyLag);
    }
    if input.policy_stale {
        return Readiness::unready(UnreadyReason::PolicyStale);
    }
    match input.disk_status {
        DiskStatus::Pressure => return Readiness::unready(UnreadyReason::DiskPressure),
        DiskStatus::Unknown => return Readiness::unready(UnreadyReason::DiskUnknown),
        DiskStatus::Ok => {}
    }
    Readiness::ready(
        &input.version,
        input.applied_index,
        input.role,
        input.leader,
        input.term,
    )
}

/// Lifecycle state of an ingest source (`O11-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceLifecycle {
    Active,
    Revoked,
    Retired,
    Closing,
}

impl SourceLifecycle {
    /// Only active sources may accept new data (`O11-1`).
    pub const fn accepts_ingest(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Already-delivered data stays readable under normal scope rules regardless of source
    /// revocation/retirement/closing; data is removed only by explicit deletion (`O11-1`).
    pub const fn allows_existing_reads(self) -> bool {
        true
    }
}

/// Source policy descriptor naming permitted services and environments (`O9-1`, `O11-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePolicyResource {
    pub source_id: String,
    pub org_id: String,
    pub project_id: String,
    pub lifecycle: SourceLifecycle,
    pub service: String,
    pub environment: String,
}

/// Stored alert condition produced by a rule, carrying the rule's explicit service links (`O17-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRuleCondition {
    pub condition_id: String,
    pub rule_id: String,
    pub org_id: String,
    pub project_id: String,
    pub state: ConditionState,
    pub severity: ImpactSeverity,
    /// Services explicitly named in the rule's links (`O17-1`).
    pub linked_services: Vec<String>,
}

/// Derived operational health of a service (`O9-1`, `O17-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealthStatus {
    Healthy,
    Unknown,
    Degraded,
    Critical,
}

/// Derived service catalog entry (`O9-1`, `O17-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealthSummary {
    pub service: String,
    pub environments: Vec<String>,
    pub status: ServiceHealthStatus,
    pub active_incidents: usize,
    pub firing_conditions: usize,
}

/// Derives services and environments strictly from ACTIVE source policies (`O9-1`), and derives
/// each service's health strictly from stored incidents and linked rule conditions (`O17-1`).
///
/// A condition produced by a rule affects a service's status ONLY if `linked_services` explicitly
/// names that service (`O17-1`).
pub fn derive_service_health(
    org_id: &str,
    project_id: &str,
    sources: &[SourcePolicyResource],
    conditions: &[StoredRuleCondition],
    incidents: &[IncidentState],
) -> Vec<ServiceHealthSummary> {
    // O9-1: services and environments come ONLY from active source policies.
    let mut services: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for src in sources {
        if src.org_id != org_id
            || src.project_id != project_id
            || src.lifecycle != SourceLifecycle::Active
            || src.service.is_empty()
        {
            continue;
        }
        let envs = services.entry(src.service.clone()).or_default();
        if !src.environment.is_empty() {
            envs.insert(src.environment.clone());
        }
    }

    let mut summaries = Vec::with_capacity(services.len());
    for (service, envs) in services {
        let mut status = ServiceHealthStatus::Healthy;
        let mut firing_conditions = 0usize;
        let mut active_incidents = 0usize;

        // O17-1: only conditions whose rule links explicitly name this service affect status.
        for cond in conditions {
            if cond.org_id != org_id || cond.project_id != project_id {
                continue;
            }
            if !cond.linked_services.iter().any(|s| s == &service) {
                continue;
            }
            match cond.state {
                ConditionState::Firing => {
                    firing_conditions += 1;
                    let cond_status = match cond.severity {
                        ImpactSeverity::Critical => ServiceHealthStatus::Critical,
                        ImpactSeverity::Major | ImpactSeverity::Minor => {
                            ServiceHealthStatus::Degraded
                        }
                    };
                    status = status.max(cond_status);
                }
                ConditionState::Unknown => {
                    if status == ServiceHealthStatus::Healthy {
                        status = ServiceHealthStatus::Unknown;
                    }
                }
                ConditionState::Recovered => {}
            }
        }

        // Stored incidents linked to this service also contribute to derived health.
        for inc in incidents {
            if inc.org_id != org_id || inc.project_id != project_id {
                continue;
            }
            let linked_to_service = inc
                .links
                .iter()
                .any(|l| l.kind == crate::incidents::LinkKind::Service && l.id == service);
            if !linked_to_service {
                continue;
            }
            if matches!(
                inc.human_status,
                HumanStatus::Open | HumanStatus::Acknowledged
            ) && inc.condition_state == ConditionState::Firing
            {
                active_incidents += 1;
                let inc_status = match inc.severity {
                    ImpactSeverity::Critical => ServiceHealthStatus::Critical,
                    ImpactSeverity::Major | ImpactSeverity::Minor => ServiceHealthStatus::Degraded,
                };
                status = status.max(inc_status);
            }
        }

        summaries.push(ServiceHealthSummary {
            service,
            environments: envs.into_iter().collect(),
            status,
            active_incidents,
            firing_conditions,
        });
    }
    summaries
}

/// Visibility verdict for data belonging to a source (`O11-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReadView {
    pub source_id: String,
    pub lifecycle: SourceLifecycle,
    pub accepts_new_data: bool,
    pub existing_data_readable: bool,
}

/// Evaluates ingest vs read availability for a source (`O11-1`).
pub fn source_read_view(source: &SourcePolicyResource) -> SourceReadView {
    SourceReadView {
        source_id: source.source_id.clone(),
        lifecycle: source.lifecycle,
        accepts_new_data: source.lifecycle.accepts_ingest(),
        existing_data_readable: source.lifecycle.allows_existing_reads(),
    }
}
