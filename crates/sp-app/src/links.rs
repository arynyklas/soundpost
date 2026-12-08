// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Cross-entity link resolution (`C04-2`):
//!
//! - Every linked target is authorized independently against the caller's opaque [`Scope`].
//! - Missing targets and unauthorized targets return the exact same indistinguishable
//!   [`LinkResolutionStatus::Unavailable`] response (zero existence oracle, zero reason leak).
//! - Replay and profile correlation explicitly distinguishes [`LinkCorrelationKind::ExplicitDirect`]
//!   links (exact shared trace/span/session/profile identifiers) from
//!   [`LinkCorrelationKind::TimeOverlapInference`] candidates (time-window overlap only).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sp_auth::{Permission, Scope, SourceName};
use sp_model::Id;

/// Entity class of a cross-linked target (`C04-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkTargetKind {
    Span,
    Trace,
    Issue,
    Incident,
    Log,
    Job,
    Replay,
    Profile,
}

impl LinkTargetKind {
    /// Returns the exact R-28 permission required to read this target kind.
    pub const fn required_permission(self) -> Permission {
        match self {
            LinkTargetKind::Replay => Permission::ReplayRead,
            LinkTargetKind::Profile => Permission::ProfilesRead,
            LinkTargetKind::Span
            | LinkTargetKind::Trace
            | LinkTargetKind::Issue
            | LinkTargetKind::Incident
            | LinkTargetKind::Log
            | LinkTargetKind::Job => Permission::TelemetryRead,
        }
    }
}

/// How a link between two entities was established (`C04-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkCorrelationKind {
    /// Explicit identifier link (e.g. matching `trace_id`, `span_id`, `replay_id`, or `profile_id`).
    ExplicitDirect,
    /// Inferred solely from overlapping time windows and resource identity (never claimed direct).
    TimeOverlapInference,
}

/// Specification of one candidate link target to resolve against a [`Scope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkTargetSpec {
    pub org: Id,
    pub project: Id,
    pub kind: LinkTargetKind,
    pub target_id: Id,
    /// If the target belongs to a `restricted_raw` source, the named source required alongside `raw.read`.
    pub restricted_source: Option<SourceName>,
    pub correlation: LinkCorrelationKind,
    /// Inclusive `[start_ns, end_ns]` overlap bounds when `correlation == TimeOverlapInference`.
    pub overlap_window: Option<(i64, i64)>,
}

/// Public resolution outcome for one link target (`C04-2`).
///
/// Missing targets, retired/wrong-org targets, and unauthorized targets ALL collapse to the
/// identical `Unavailable` variant with ZERO differing fields or reason codes!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LinkResolutionStatus {
    Resolved {
        target_id: String,
        project_id: String,
        kind: LinkTargetKind,
        correlation: LinkCorrelationKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlap_start_ns: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlap_end_ns: Option<String>,
    },
    /// Indistinguishable across missing, cross-org, and unauthorized targets (`C04-2`).
    Unavailable,
}

/// One resolved entry in a link resolution response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLink {
    pub target_id: String,
    pub outcome: LinkResolutionStatus,
}

/// Backing existence lookup seam for [`LinkResolver`].
pub trait LinkTargetStore {
    /// Returns `true` iff `(org, project, kind, target_id)` currently exists and is live.
    fn target_exists(&self, org: Id, project: Id, kind: LinkTargetKind, target_id: Id) -> bool;
}

/// Simple set-backed [`LinkTargetStore`] useful for both runtime index projections and tests.
#[derive(Clone, Debug, Default)]
pub struct SetLinkTargetStore {
    existing: BTreeSet<(Id, Id, LinkTargetKind, Id)>,
}

impl SetLinkTargetStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, org: Id, project: Id, kind: LinkTargetKind, target_id: Id) {
        self.existing.insert((org, project, kind, target_id));
    }

    pub fn remove(&mut self, org: Id, project: Id, kind: LinkTargetKind, target_id: Id) {
        self.existing.remove(&(org, project, kind, target_id));
    }
}

impl LinkTargetStore for SetLinkTargetStore {
    fn target_exists(&self, org: Id, project: Id, kind: LinkTargetKind, target_id: Id) -> bool {
        self.existing.contains(&(org, project, kind, target_id))
    }
}

/// Independent per-target cross-entity link resolver (`C04-2`).
pub struct LinkResolver;

impl LinkResolver {
    /// Authorizes `spec` independently against `scope`.
    pub fn is_target_authorized(scope: &Scope, spec: &LinkTargetSpec) -> bool {
        if scope.org() != spec.org {
            return false;
        }
        if !scope.allows(spec.project, spec.kind.required_permission()) {
            return false;
        }
        if let Some(ref source_name) = spec.restricted_source
            && !(scope.allows(spec.project, Permission::RawRead)
                && scope.allows_source(spec.project, source_name))
        {
            return false;
        }
        true
    }

    /// Resolves one target, collapsing missing and unauthorized targets to identical
    /// [`LinkResolutionStatus::Unavailable`].
    pub fn resolve_one(
        scope: &Scope,
        spec: &LinkTargetSpec,
        store: &dyn LinkTargetStore,
    ) -> ResolvedLink {
        let target_id_str = spec.target_id.to_string();
        if !Self::is_target_authorized(scope, spec) {
            return ResolvedLink {
                target_id: target_id_str,
                outcome: LinkResolutionStatus::Unavailable,
            };
        }
        if !store.target_exists(spec.org, spec.project, spec.kind, spec.target_id) {
            return ResolvedLink {
                target_id: target_id_str,
                outcome: LinkResolutionStatus::Unavailable,
            };
        }
        let (overlap_start_ns, overlap_end_ns) = match spec.correlation {
            LinkCorrelationKind::ExplicitDirect => (None, None),
            LinkCorrelationKind::TimeOverlapInference => match spec.overlap_window {
                Some((s, e)) => (
                    Some(sp_model::format_canonical_i64(s)),
                    Some(sp_model::format_canonical_i64(e)),
                ),
                None => (None, None),
            },
        };
        ResolvedLink {
            target_id: target_id_str.clone(),
            outcome: LinkResolutionStatus::Resolved {
                target_id: target_id_str,
                project_id: spec.project.to_string(),
                kind: spec.kind,
                correlation: spec.correlation,
                overlap_start_ns,
                overlap_end_ns,
            },
        }
    }

    /// Resolves every link target independently against `scope` (`C04-2`).
    pub fn resolve_links(
        scope: &Scope,
        targets: &[LinkTargetSpec],
        store: &dyn LinkTargetStore,
    ) -> Vec<ResolvedLink> {
        targets
            .iter()
            .map(|spec| Self::resolve_one(scope, spec, store))
            .collect()
    }
}

/// Candidate replay or profile window evaluated for correlation against an anchor entity (`C04-2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrelationCandidate {
    pub org: Id,
    pub project: Id,
    pub kind: LinkTargetKind,
    pub target_id: Id,
    pub service_id: String,
    pub start_ns: i64,
    pub end_ns: i64,
    /// Explicit foreign-key IDs attached to the replay/profile (e.g. `trace_id`, `span_id`).
    pub explicit_link_ids: Vec<Id>,
    pub restricted_source: Option<SourceName>,
}

/// Anchor entity window (e.g. trace, span, error, or incident) used to correlate replays and profiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrelationAnchor {
    pub entity_id: Id,
    pub service_id: String,
    pub start_ns: i64,
    pub end_ns: i64,
}

/// Correlates replay and profile candidates against `anchor`, authorizing each candidate
/// independently and explicitly distinguishing [`LinkCorrelationKind::ExplicitDirect`] links from
/// [`LinkCorrelationKind::TimeOverlapInference`] candidates (`C04-2`).
pub fn correlate_replay_and_profile(
    scope: &Scope,
    anchor: &CorrelationAnchor,
    candidates: &[CorrelationCandidate],
    store: &dyn LinkTargetStore,
) -> Vec<ResolvedLink> {
    let mut specs = Vec::new();
    for cand in candidates {
        if !matches!(cand.kind, LinkTargetKind::Replay | LinkTargetKind::Profile) {
            continue;
        }
        if cand.explicit_link_ids.contains(&anchor.entity_id) {
            specs.push(LinkTargetSpec {
                org: cand.org,
                project: cand.project,
                kind: cand.kind,
                target_id: cand.target_id,
                restricted_source: cand.restricted_source.clone(),
                correlation: LinkCorrelationKind::ExplicitDirect,
                overlap_window: None,
            });
            continue;
        }
        // Time-overlap inference requires matching service and a non-empty time intersection.
        if cand.service_id == anchor.service_id {
            let overlap_start = cand.start_ns.max(anchor.start_ns);
            let overlap_end = cand.end_ns.min(anchor.end_ns);
            if overlap_start <= overlap_end {
                specs.push(LinkTargetSpec {
                    org: cand.org,
                    project: cand.project,
                    kind: cand.kind,
                    target_id: cand.target_id,
                    restricted_source: cand.restricted_source.clone(),
                    correlation: LinkCorrelationKind::TimeOverlapInference,
                    overlap_window: Some((overlap_start, overlap_end)),
                });
            }
        }
    }
    LinkResolver::resolve_links(scope, &specs, store)
}
