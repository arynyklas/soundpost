// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure incident reducer separating human status, condition freshness, impact & ACK revisions,
//! snooze & maintenance windows, severity mapping, monotonic source epochs/sequences, and hard
//! state bounds (`C08-1`, `D11-1`, `D11-5`, `O26-1`, `O27-1`, `O37-1`, `O92-1`, `R02-1`,
//! `R12-1`, `R14-1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{WorkflowError, WorkflowResult};

/// Default maximum snooze/maintenance window duration (`D11-5`): 7 days.
pub const DEFAULT_MAX_WINDOW_NS: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;
/// Hard upper cap on snooze/maintenance window duration: 30 days.
pub const HARD_MAX_WINDOW_NS: i64 = 30 * 24 * 60 * 60 * 1_000_000_000;
/// Maximum incident stubs per project (`O37-1`).
pub const MAX_INCIDENT_STUBS_PER_PROJECT: usize = 4096;
/// Maximum serialized condition state per project (`O37-1`): 8 MiB.
pub const MAX_CONDITION_STATE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum counted late commands tracked per incident (`O37-1`).
pub const MAX_COUNTED_LATE_COMMANDS: usize = 64;
/// Maximum reason byte length.
pub const MAX_REASON_BYTES: usize = 256;
/// Maximum title byte length.
pub const MAX_TITLE_BYTES: usize = 256;
/// Maximum note byte length.
pub const MAX_NOTE_BYTES: usize = 4096;

/// Alert rule severity vocabulary (`O26-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertRuleSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

impl AlertRuleSeverity {
    /// Parses a closed alert-rule severity string (`O26-1`).
    pub fn parse(s: &str) -> WorkflowResult<Self> {
        match s {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            "critical" => Ok(Self::Critical),
            _ => Err(WorkflowError::Invalid("alert_rule_severity_invalid")),
        }
    }
}

/// Incident impact severity (`O27-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactSeverity {
    Minor = 1,
    Major = 2,
    Critical = 3,
}

/// Maps a condition severity string to `ImpactSeverity` (`O27-1`):
/// - `"critical"` -> `Critical`
/// - `"error"` -> `Major`
/// - `"warning"`, `"info"`, or anything else -> `Minor`
///
/// Therefore a transition from `"warning"` to `"error"` is a visible severity increase
/// (`Minor -> Major`).
pub fn map_condition_severity(condition_severity: &str) -> ImpactSeverity {
    match condition_severity {
        "critical" => ImpactSeverity::Critical,
        "error" => ImpactSeverity::Major,
        _ => ImpactSeverity::Minor,
    }
}

/// Human workflow status of an incident (separated from condition state/freshness).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanStatus {
    Open,
    Acknowledged,
    Resolved,
    /// Retired incidents can NEVER be reopened (`O37-1`).
    Retired,
}

/// Observed condition state of an underlying source/alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionState {
    Firing,
    Recovered,
    Unknown,
}

/// Freshness of the condition evidence (`C08-1`: missing/stale data is never `Recovered`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionFreshness {
    Fresh,
    Stale,
    Unknown,
}

/// Origin class enforcing human-only vs system-only actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOrigin {
    Human,
    System,
}

/// Source impact update carrying monotonic `(source_epoch, source_seq)` (`D11-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactSnapshot {
    pub condition_id: String,
    pub episode_id: String,
    pub severity: ImpactSeverity,
    pub condition_state: ConditionState,
    pub freshness: ConditionFreshness,
    pub source_epoch: u64,
    pub source_seq: u64,
}

impl ImpactSnapshot {
    pub fn is_valid(&self) -> bool {
        if self.condition_id.is_empty() || self.episode_id.is_empty() {
            return false;
        }
        // Missing, stale, or unknown freshness can NEVER be classified as Recovered.
        !(self.condition_state == ConditionState::Recovered
            && self.freshness != ConditionFreshness::Fresh)
    }
}

/// Typed entity link attached to an incident (`D11-1`, `R12-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityLink {
    pub kind: LinkKind,
    pub id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Condition,
    Issue,
    Release,
    Service,
    Incident,
}

/// External link reference (e.g., GitLab one-way issue link, `O92-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalReference {
    pub provider: String,
    pub project_path: String,
    pub external_id: String,
    pub url: String,
    pub linked_at_ns: i64,
}

/// Acknowledgement record capturing the impact revision acknowledged (`R14-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckRecord {
    pub actor: String,
    pub at_ns: i64,
    pub ack_revision: u64,
    pub acked_impact_revision: u64,
    pub acked_severity: ImpactSeverity,
}

/// Active snooze or maintenance window (`D11-5`, `R14-1`).
///
/// Suppresses notification delivery ONLY; never alters condition freshness or failure evidence,
/// and sends at most 1 current-state update upon expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionWindow {
    pub scope: String,
    pub reason: String,
    pub actor: String,
    pub started_at_ns: i64,
    pub until_ns: i64,
    pub expiry_update_sent: bool,
}

impl SuppressionWindow {
    pub fn is_active(&self, at_ns: i64) -> bool {
        at_ns < self.until_ns
    }
}

/// Timeline note attached by a human operator (`O92-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineNote {
    pub command_id: String,
    pub actor: String,
    pub at_ns: i64,
    pub text: String,
}

/// Target scope of an incident command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTarget {
    pub org_id: String,
    pub project_id: String,
    pub incident_id: String,
}

/// Action kinds processed by the pure incident reducer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IncidentActionKind {
    Open {
        impact: ImpactSnapshot,
        title: Option<String>,
    },
    Impact {
        impact: ImpactSnapshot,
    },
    Ack,
    Resolve {
        reason: String,
    },
    Reopen {
        reason: String,
    },
    Retire {
        reason: String,
    },
    Assign {
        owner: Option<String>,
    },
    Snooze {
        scope: String,
        reason: String,
        until_ns: i64,
        max_window_ns: Option<i64>,
    },
    Unsnooze {
        reason: String,
    },
    Maintenance {
        scope: String,
        reason: String,
        until_ns: i64,
        max_window_ns: Option<i64>,
    },
    MaintenanceEnd {
        reason: String,
    },
    ExpireWindows,
    Link {
        link: EntityLink,
    },
    SetTitle {
        title: String,
    },
    AddNote {
        note: String,
    },
    AttachExternal {
        reference: ExternalReference,
    },
}

/// Deterministic command input to `apply_incident_action`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentAction {
    pub command_id: String,
    pub expected_version: u64,
    pub target: IncidentTarget,
    pub actor: String,
    pub origin: ActionOrigin,
    pub kind: IncidentActionKind,
}

/// Timeline entry persisted in the incident state so `replay_incident` reproduces state exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub version: u64,
    pub at_ns: i64,
    pub action: IncidentAction,
}

/// Pure side-effect intent emitted by the reducer (never performs I/O directly).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IncidentEffect {
    Audit {
        incident_id: String,
        version: u64,
        command_id: String,
        actor: String,
        origin: ActionOrigin,
    },
    NotifyStateChange {
        incident_id: String,
        impact_revision: u64,
        severity: ImpactSeverity,
        reason: String,
    },
    ExpiryCurrentStateUpdate {
        incident_id: String,
        impact_revision: u64,
        window_kind: String,
    },
}

/// Authoritative state of one incident (`C08-1`, `D11-1`, `D11-5`, `O37-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentState {
    pub id: String,
    pub org_id: String,
    pub project_id: String,
    pub version: u64,
    pub human_status: HumanStatus,
    pub condition_state: ConditionState,
    pub freshness: ConditionFreshness,
    pub severity: ImpactSeverity,
    pub impact_revision: u64,
    pub ack_revision: u64,
    pub last_source_epoch: u64,
    pub last_source_seq: u64,
    pub title: String,
    pub owner: Option<String>,
    pub ack: Option<AckRecord>,
    pub snooze: Option<SuppressionWindow>,
    pub maintenance: Option<SuppressionWindow>,
    pub links: Vec<EntityLink>,
    pub notes: Vec<TimelineNote>,
    pub external_links: Vec<ExternalReference>,
    pub counted_late_commands: Vec<String>,
    pub timeline: Vec<TimelineEntry>,
}

impl Default for IncidentState {
    fn default() -> Self {
        Self {
            id: String::new(),
            org_id: String::new(),
            project_id: String::new(),
            version: 0,
            human_status: HumanStatus::Open,
            condition_state: ConditionState::Unknown,
            freshness: ConditionFreshness::Unknown,
            severity: ImpactSeverity::Minor,
            impact_revision: 0,
            ack_revision: 0,
            last_source_epoch: 0,
            last_source_seq: 0,
            title: String::new(),
            owner: None,
            ack: None,
            snooze: None,
            maintenance: None,
            links: Vec::new(),
            notes: Vec::new(),
            external_links: Vec::new(),
            counted_late_commands: Vec::new(),
            timeline: Vec::new(),
        }
    }
}

impl IncidentState {
    /// Reports whether notification delivery is currently suppressed by an active snooze or
    /// maintenance window at `at_ns`.
    pub fn is_delivery_suppressed(&self, at_ns: i64) -> bool {
        self.snooze.as_ref().is_some_and(|w| w.is_active(at_ns))
            || self
                .maintenance
                .as_ref()
                .is_some_and(|w| w.is_active(at_ns))
    }

    /// Rebuilds the exact state as it stood immediately after `version`.
    pub fn at_version(&self, version: u64) -> WorkflowResult<IncidentState> {
        if version == 0 || (version as usize) > self.timeline.len() {
            return Err(WorkflowError::NotFound("incident_version_not_found"));
        }
        replay_incident(&self.timeline[..(version as usize)])
    }
}

/// Replays a timeline to deterministically reconstruct `IncidentState`.
pub fn replay_incident(timeline: &[TimelineEntry]) -> WorkflowResult<IncidentState> {
    let mut state = IncidentState::default();
    for entry in timeline {
        let (next, _) = apply_incident_action(&state, entry.action.clone(), entry.at_ns)?;
        state = next;
    }
    Ok(state)
}

/// Pure incident reducer (`C08-1`, `D11-1`, `D11-5`, `O27-1`, `O37-1`, `R12-1`, `R14-1`).
///
/// - Repeated `command_id` from the same actor with identical payload returns the original
///   state as it stood at that command with NO new effects.
/// - Same `command_id` with different payload returns `Conflict`.
/// - Stale `expected_version` returns `WorkflowError::version_conflict(state.version)` (HTTP 409).
/// - Retired incidents can NEVER be reopened (`O37-1`).
/// - Late source impact events (`(epoch, seq) < (last_source_epoch, last_source_seq)`) cannot
///   overwrite newer trusted state (`D11-1`, `R12-1`), and counted late commands are bounded at 64.
pub fn apply_incident_action(
    state: &IncidentState,
    action: IncidentAction,
    at_ns: i64,
) -> WorkflowResult<(IncidentState, Vec<IncidentEffect>)> {
    validate_action(&action, at_ns)?;

    if state.version > 0 {
        if state.id != action.target.incident_id
            || state.org_id != action.target.org_id
            || state.project_id != action.target.project_id
        {
            return Err(WorkflowError::NotFound("incident_scope_mismatch"));
        }
        if let Some(entry) = state
            .timeline
            .iter()
            .find(|e| e.action.command_id == action.command_id)
        {
            if entry.action.actor != action.actor {
                return Err(WorkflowError::NotFound("incident_command_foreign_actor"));
            }
            if entry.action != action {
                return Err(WorkflowError::conflict("incident_command_reused"));
            }
            let original = state.at_version(entry.version)?;
            return Ok((original, Vec::new()));
        }
    }

    if matches!(action.kind, IncidentActionKind::Open { .. }) {
        if state.version != 0 {
            return Err(WorkflowError::version_conflict(state.version));
        }
    } else {
        if state.version == 0 {
            return Err(WorkflowError::NotFound("incident_not_found"));
        }
        if action.expected_version != state.version {
            return Err(WorkflowError::version_conflict(state.version));
        }
    }

    // Retired incidents can NEVER be reopened (`O37-1`).
    if state.human_status == HumanStatus::Retired
        && !matches!(
            action.kind,
            IncidentActionKind::AddNote { .. } | IncidentActionKind::SetTitle { .. }
        )
    {
        return Err(WorkflowError::conflict("incident_retired_immutable"));
    }

    let mut next = state.clone();
    let mut effects = Vec::new();

    match &action.kind {
        IncidentActionKind::Open { impact, title } => {
            next.id = action.target.incident_id.clone();
            next.org_id = action.target.org_id.clone();
            next.project_id = action.target.project_id.clone();
            next.human_status = HumanStatus::Open;
            next.condition_state = impact.condition_state;
            next.freshness = impact.freshness;
            next.severity = impact.severity;
            next.impact_revision = 1;
            next.last_source_epoch = impact.source_epoch;
            next.last_source_seq = impact.source_seq;
            next.title = title.clone().unwrap_or_default();
            effects.push(IncidentEffect::NotifyStateChange {
                incident_id: next.id.clone(),
                impact_revision: next.impact_revision,
                severity: next.severity,
                reason: "incident_opened".to_owned(),
            });
        }
        IncidentActionKind::Impact { impact } => {
            // Monotonic (source_epoch, source_seq) check: late events NEVER overwrite newer state.
            let incoming_pos = (impact.source_epoch, impact.source_seq);
            let current_pos = (next.last_source_epoch, next.last_source_seq);
            if incoming_pos <= current_pos {
                if next.counted_late_commands.len() >= MAX_COUNTED_LATE_COMMANDS {
                    return Err(WorkflowError::Quota("incident_late_command_bound_exceeded"));
                }
                next.counted_late_commands.push(action.command_id.clone());
                next.version += 1;
                next.timeline.push(TimelineEntry {
                    version: next.version,
                    at_ns,
                    action: action.clone(),
                });
                effects.push(IncidentEffect::Audit {
                    incident_id: next.id.clone(),
                    version: next.version,
                    command_id: action.command_id,
                    actor: action.actor,
                    origin: action.origin,
                });
                return Ok((next, effects));
            }
            let prev_severity = next.severity;
            let prev_condition = next.condition_state;
            next.last_source_epoch = impact.source_epoch;
            next.last_source_seq = impact.source_seq;
            next.condition_state = impact.condition_state;
            next.freshness = impact.freshness;
            next.severity = impact.severity;

            let worse_impact = impact.severity > prev_severity;
            let recovered = prev_condition == ConditionState::Firing
                && impact.condition_state == ConditionState::Recovered;
            if worse_impact || recovered || prev_condition != impact.condition_state {
                next.impact_revision += 1;
                if !next.is_delivery_suppressed(at_ns) {
                    let reason = if worse_impact {
                        "impact_escalated"
                    } else if recovered {
                        "condition_recovered"
                    } else {
                        "impact_changed"
                    };
                    effects.push(IncidentEffect::NotifyStateChange {
                        incident_id: next.id.clone(),
                        impact_revision: next.impact_revision,
                        severity: next.severity,
                        reason: reason.to_owned(),
                    });
                }
            }
        }
        IncidentActionKind::Ack => {
            // ACK pauses reminders only; does NOT alter condition state or freshness (`R14-1`).
            next.human_status = HumanStatus::Acknowledged;
            next.ack_revision += 1;
            next.ack = Some(AckRecord {
                actor: action.actor.clone(),
                at_ns,
                ack_revision: next.ack_revision,
                acked_impact_revision: next.impact_revision,
                acked_severity: next.severity,
            });
        }
        IncidentActionKind::Resolve { .. } => {
            // Resolving human incident does NOT repair condition_state (`R12-1`).
            next.human_status = HumanStatus::Resolved;
        }
        IncidentActionKind::Reopen { .. } => {
            next.human_status = HumanStatus::Open;
        }
        IncidentActionKind::Retire { .. } => {
            next.human_status = HumanStatus::Retired;
        }
        IncidentActionKind::Assign { owner } => {
            next.owner = owner.clone();
        }
        IncidentActionKind::Snooze {
            scope,
            reason,
            until_ns,
            ..
        } => {
            next.snooze = Some(SuppressionWindow {
                scope: scope.clone(),
                reason: reason.clone(),
                actor: action.actor.clone(),
                started_at_ns: at_ns,
                until_ns: *until_ns,
                expiry_update_sent: false,
            });
        }
        IncidentActionKind::Unsnooze { .. } => {
            next.snooze = None;
        }
        IncidentActionKind::Maintenance {
            scope,
            reason,
            until_ns,
            ..
        } => {
            next.maintenance = Some(SuppressionWindow {
                scope: scope.clone(),
                reason: reason.clone(),
                actor: action.actor.clone(),
                started_at_ns: at_ns,
                until_ns: *until_ns,
                expiry_update_sent: false,
            });
        }
        IncidentActionKind::MaintenanceEnd { .. } => {
            next.maintenance = None;
        }
        IncidentActionKind::ExpireWindows => {
            // Emit at most 1 current-state update per expired window (`D11-5`).
            let mut emitted = false;
            if let Some(w) = &mut next.snooze
                && at_ns >= w.until_ns
                && !w.expiry_update_sent
            {
                w.expiry_update_sent = true;
                if !emitted
                    && !next
                        .maintenance
                        .as_ref()
                        .is_some_and(|m| m.is_active(at_ns))
                {
                    emitted = true;
                    effects.push(IncidentEffect::ExpiryCurrentStateUpdate {
                        incident_id: next.id.clone(),
                        impact_revision: next.impact_revision,
                        window_kind: "snooze".to_owned(),
                    });
                }
                next.snooze = None;
            }
            if let Some(w) = &mut next.maintenance
                && at_ns >= w.until_ns
                && !w.expiry_update_sent
            {
                w.expiry_update_sent = true;
                if !emitted && !next.snooze.as_ref().is_some_and(|s| s.is_active(at_ns)) {
                    effects.push(IncidentEffect::ExpiryCurrentStateUpdate {
                        incident_id: next.id.clone(),
                        impact_revision: next.impact_revision,
                        window_kind: "maintenance".to_owned(),
                    });
                }
                next.maintenance = None;
            }
        }
        IncidentActionKind::Link { link } => {
            if !next.links.contains(link) {
                next.links.push(link.clone());
            }
        }
        IncidentActionKind::SetTitle { title } => {
            next.title = title.clone();
        }
        IncidentActionKind::AddNote { note } => {
            next.notes.push(TimelineNote {
                command_id: action.command_id.clone(),
                actor: action.actor.clone(),
                at_ns,
                text: note.clone(),
            });
        }
        IncidentActionKind::AttachExternal { reference } => {
            if !next
                .external_links
                .iter()
                .any(|e| e.provider == reference.provider && e.external_id == reference.external_id)
            {
                next.external_links.push(reference.clone());
            }
        }
    }

    next.version += 1;
    next.timeline.push(TimelineEntry {
        version: next.version,
        at_ns,
        action: action.clone(),
    });
    effects.push(IncidentEffect::Audit {
        incident_id: next.id.clone(),
        version: next.version,
        command_id: action.command_id,
        actor: action.actor,
        origin: action.origin,
    });

    Ok((next, effects))
}

fn validate_action(a: &IncidentAction, at_ns: i64) -> WorkflowResult<()> {
    if a.command_id.is_empty()
        || a.actor.is_empty()
        || a.target.org_id.is_empty()
        || a.target.project_id.is_empty()
        || a.target.incident_id.is_empty()
        || at_ns <= 0
    {
        return Err(WorkflowError::Invalid("incident_action_invalid"));
    }

    let human_only = matches!(
        a.kind,
        IncidentActionKind::Ack
            | IncidentActionKind::Resolve { .. }
            | IncidentActionKind::Reopen { .. }
            | IncidentActionKind::Retire { .. }
            | IncidentActionKind::Assign { .. }
            | IncidentActionKind::Snooze { .. }
            | IncidentActionKind::Unsnooze { .. }
            | IncidentActionKind::Maintenance { .. }
            | IncidentActionKind::MaintenanceEnd { .. }
            | IncidentActionKind::SetTitle { .. }
            | IncidentActionKind::AddNote { .. }
            | IncidentActionKind::AttachExternal { .. }
    );
    let system_only = matches!(
        a.kind,
        IncidentActionKind::Impact { .. } | IncidentActionKind::ExpireWindows
    );
    if human_only && a.origin != ActionOrigin::Human {
        return Err(WorkflowError::Forbidden("incident_human_origin_required"));
    }
    if system_only && a.origin != ActionOrigin::System {
        return Err(WorkflowError::Forbidden("incident_system_origin_required"));
    }

    match &a.kind {
        IncidentActionKind::Open { impact, title } => {
            if a.expected_version != 0 || !impact.is_valid() {
                return Err(WorkflowError::Invalid("incident_open_invalid"));
            }
            if let Some(t) = title
                && !valid_title(t)
            {
                return Err(WorkflowError::Invalid("incident_title_invalid"));
            }
        }
        IncidentActionKind::Impact { impact } => {
            if !impact.is_valid() {
                return Err(WorkflowError::Invalid("incident_impact_invalid"));
            }
        }
        IncidentActionKind::Resolve { reason }
        | IncidentActionKind::Reopen { reason }
        | IncidentActionKind::Retire { reason }
        | IncidentActionKind::Unsnooze { reason }
        | IncidentActionKind::MaintenanceEnd { reason } => {
            if !valid_reason(reason) {
                return Err(WorkflowError::Invalid("incident_reason_invalid"));
            }
        }
        IncidentActionKind::Snooze {
            scope,
            reason,
            until_ns,
            max_window_ns,
        }
        | IncidentActionKind::Maintenance {
            scope,
            reason,
            until_ns,
            max_window_ns,
        } => {
            if scope.is_empty() || !valid_reason(reason) {
                return Err(WorkflowError::Invalid("incident_window_fields_invalid"));
            }
            let limit = max_window_ns.unwrap_or(DEFAULT_MAX_WINDOW_NS);
            if limit <= 0
                || limit > HARD_MAX_WINDOW_NS
                || *until_ns <= at_ns
                || until_ns.saturating_sub(at_ns) > limit
            {
                return Err(WorkflowError::Invalid("incident_window_bounds_invalid"));
            }
        }
        IncidentActionKind::Assign { owner } => {
            if let Some(o) = owner
                && o.is_empty()
            {
                return Err(WorkflowError::Invalid("incident_owner_empty"));
            }
        }
        IncidentActionKind::Link { link } => {
            if link.id.is_empty()
                || (link.kind == LinkKind::Incident && link.id == a.target.incident_id)
            {
                return Err(WorkflowError::Invalid("incident_link_invalid"));
            }
        }
        IncidentActionKind::SetTitle { title } => {
            if !valid_title(title) {
                return Err(WorkflowError::Invalid("incident_title_invalid"));
            }
        }
        IncidentActionKind::AddNote { note } => {
            if !valid_note(note) {
                return Err(WorkflowError::Invalid("incident_note_invalid"));
            }
        }
        IncidentActionKind::AttachExternal { reference } => {
            if reference.provider.is_empty()
                || reference.external_id.is_empty()
                || reference.url.is_empty()
            {
                return Err(WorkflowError::Invalid("incident_external_invalid"));
            }
        }
        IncidentActionKind::Ack | IncidentActionKind::ExpireWindows => {}
    }

    Ok(())
}

fn valid_reason(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_REASON_BYTES && !s.chars().any(char::is_control)
}

fn valid_title(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TITLE_BYTES && s == s.trim() && !s.chars().any(char::is_control)
}

fn valid_note(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NOTE_BYTES
        && !s.trim().is_empty()
        && !s.chars().any(|c| c != '\n' && c.is_control())
}

/// Project-scoped incident & condition book enforcing hard bounds (`O37-1`):
/// - At most `MAX_INCIDENT_STUBS_PER_PROJECT` (4,096) incident stubs per project
/// - At most `MAX_CONDITION_STATE_BYTES` (8 MiB) condition state per project
#[derive(Clone, Debug, Default)]
pub struct ProjectIncidentBook {
    incidents: BTreeMap<(String, String, String), IncidentState>,
    condition_state: BTreeMap<(String, String, String), Vec<u8>>,
}

impl ProjectIncidentBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates an incident while enforcing the 4,096 stub bound per project (`O37-1`).
    pub fn put_incident(&mut self, state: IncidentState) -> WorkflowResult<()> {
        let key = (
            state.org_id.clone(),
            state.project_id.clone(),
            state.id.clone(),
        );
        if !self.incidents.contains_key(&key) {
            let count = self
                .incidents
                .keys()
                .filter(|(o, p, _)| o == &state.org_id && p == &state.project_id)
                .count();
            if count >= MAX_INCIDENT_STUBS_PER_PROJECT {
                return Err(WorkflowError::Quota("project_incident_stub_bound_exceeded"));
            }
        }
        self.incidents.insert(key, state);
        Ok(())
    }

    /// Reads an incident by scoped key.
    pub fn get_incident(
        &self,
        org_id: &str,
        project_id: &str,
        incident_id: &str,
    ) -> Option<&IncidentState> {
        self.incidents.get(&(
            org_id.to_owned(),
            project_id.to_owned(),
            incident_id.to_owned(),
        ))
    }

    /// Lists all incidents for one `(org, project)`.
    pub fn list_incidents(&self, org_id: &str, project_id: &str) -> Vec<&IncidentState> {
        self.incidents
            .iter()
            .filter(|((o, p, _), _)| o == org_id && p == project_id)
            .map(|(_, v)| v)
            .collect()
    }

    /// Stores condition state bytes for a condition while enforcing the 8 MiB per-project cap (`O37-1`).
    pub fn put_condition_state(
        &mut self,
        org_id: &str,
        project_id: &str,
        condition_id: &str,
        bytes: Vec<u8>,
    ) -> WorkflowResult<()> {
        let key = (
            org_id.to_owned(),
            project_id.to_owned(),
            condition_id.to_owned(),
        );
        let existing_len = self.condition_state.get(&key).map(Vec::len).unwrap_or(0);
        let current_total: usize = self
            .condition_state
            .iter()
            .filter(|((o, p, _), _)| o == org_id && p == project_id)
            .map(|(_, v)| v.len())
            .sum();
        let next_total = current_total - existing_len + bytes.len();
        if next_total > MAX_CONDITION_STATE_BYTES {
            return Err(WorkflowError::Quota(
                "project_condition_state_bound_exceeded",
            ));
        }
        self.condition_state.insert(key, bytes);
        Ok(())
    }
}
