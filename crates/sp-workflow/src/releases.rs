// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Partial-order release ancestry graph, active-policy service release lists, and
//! project-scoped `release.write` authorization (`C07-4`, `D11-2`, `O18-1`, `O93-1`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sp_model::Id;

use crate::{WorkflowError, WorkflowResult};

/// Partial-order relation between two releases in the immutable parent DAG.
///
/// Missing parents, cross-scope edges, and cycles ALWAYS yield `Unknown` —
/// release versions are never compared lexically or by build timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseOrder {
    Same,
    Ancestor,
    Descendant,
    Concurrent,
    Unknown,
}

/// Immutable release node in the per-project release graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub id: String,
    pub org_id: String,
    pub project_id: String,
    pub version: String,
    pub parents: Vec<String>,
    pub built_at_ns: i64,
    pub deploy_timestamps_ns: Vec<DeployRecord>,
}

/// Recorded deploy timestamp for a release into an environment/service (`O92-1`, `O93-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployRecord {
    pub deploy_id: String,
    pub service: String,
    pub environment: String,
    pub deployed_at_ns: i64,
    pub actor: String,
}

/// Immutable partial-order release DAG keyed by canonical release ID.
pub type ReleaseGraph = BTreeMap<String, ReleaseRecord>;

/// Computes the partial-order relation of release `a` relative to release `b`
/// (`Ancestor` means `a` is an ancestor of `b`; `Descendant` means `a` descends from `b`).
pub fn relation(graph: &ReleaseGraph, a: &str, b: &str) -> ReleaseOrder {
    let Some(left) = graph.get(a) else {
        return ReleaseOrder::Unknown;
    };
    if left.id != a || left.org_id.is_empty() || left.project_id.is_empty() {
        return ReleaseOrder::Unknown;
    }
    let Some(right) = graph.get(b) else {
        return ReleaseOrder::Unknown;
    };
    if right.id != b || right.org_id != left.org_id || right.project_id != left.project_id {
        return ReleaseOrder::Unknown;
    }

    let Some(anc_a) = ancestors(graph, a, &left.org_id, &left.project_id) else {
        return ReleaseOrder::Unknown;
    };
    let Some(anc_b) = ancestors(graph, b, &left.org_id, &left.project_id) else {
        return ReleaseOrder::Unknown;
    };

    if a == b {
        ReleaseOrder::Same
    } else if anc_b.contains(a) {
        ReleaseOrder::Ancestor
    } else if anc_a.contains(b) {
        ReleaseOrder::Descendant
    } else {
        ReleaseOrder::Concurrent
    }
}

fn ancestors<'a>(
    graph: &'a ReleaseGraph,
    start: &'a str,
    org_id: &str,
    project_id: &str,
) -> Option<BTreeSet<&'a str>> {
    // 0 = unvisited, 1 = visiting (on stack), 2 = finished
    let mut colors: BTreeMap<&'a str, u8> = BTreeMap::new();
    let mut out: BTreeSet<&'a str> = BTreeSet::new();
    let mut stack: Vec<(&'a str, bool)> = vec![(start, false)];

    while let Some((node, exit)) = stack.pop() {
        if exit {
            colors.insert(node, 2);
            continue;
        }
        match colors.get(node).copied().unwrap_or(0) {
            1 => return None, // Cycle -> Unknown
            2 => continue,
            _ => {}
        }
        let rec = graph.get(node)?;
        if rec.id != node || rec.org_id != org_id || rec.project_id != project_id {
            return None;
        }
        colors.insert(node, 1);
        out.insert(rec.id.as_str());
        stack.push((rec.id.as_str(), true));
        for parent in &rec.parents {
            stack.push((parent.as_str(), false));
        }
    }
    Some(out)
}

/// Active source policy entry describing permitted builds for a service (`O18-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSourceBuild {
    pub org_id: String,
    pub project_id: String,
    pub service: String,
    pub environment: String,
    pub build_version: String,
    pub source_active: bool,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
}

/// Entry in a service's release list (`O18-1`: derived strictly from active source policies,
/// NOT from release registry records).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReleaseSummary {
    pub service: String,
    pub environment: String,
    pub build_version: String,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
}

/// Builds the release list for a service strictly from builds permitted by active source policies
/// (`O18-1`). Releases registered in `ReleaseGraph` that are not permitted by an active source
/// policy are excluded.
pub fn derive_service_releases(
    org_id: &str,
    project_id: &str,
    service: &str,
    active_builds: &[ActiveSourceBuild],
) -> Vec<ServiceReleaseSummary> {
    let mut merged: BTreeMap<(String, String), ServiceReleaseSummary> = BTreeMap::new();
    for b in active_builds {
        if !b.source_active
            || b.org_id != org_id
            || b.project_id != project_id
            || b.service != service
            || b.build_version.is_empty()
        {
            continue;
        }
        let key = (b.environment.clone(), b.build_version.clone());
        merged
            .entry(key)
            .and_modify(|e| {
                e.first_seen_ns = e.first_seen_ns.min(b.first_seen_ns);
                e.last_seen_ns = e.last_seen_ns.max(b.last_seen_ns);
            })
            .or_insert_with(|| ServiceReleaseSummary {
                service: b.service.clone(),
                environment: b.environment.clone(),
                build_version: b.build_version.clone(),
                first_seen_ns: b.first_seen_ns,
                last_seen_ns: b.last_seen_ns,
            });
    }
    let mut out: Vec<ServiceReleaseSummary> = merged.into_values().collect();
    out.sort_by(|a, b| {
        b.last_seen_ns
            .cmp(&a.last_seen_ns)
            .then_with(|| a.environment.cmp(&b.environment))
            .then_with(|| a.build_version.cmp(&b.build_version))
    });
    out
}

/// Narrow authorization descriptor enforcing `O93-1`:
/// - Server tokens NEVER hold `org.admin`.
/// - Project-scoped `release.write` allows registering releases, recording deploys, and uploading
///   source maps strictly for the granted `(org_id, project_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseWriteGrant {
    pub principal_id: String,
    pub is_server_token: bool,
    pub org_id: String,
    pub project_id: String,
    pub capabilities: BTreeSet<String>,
}

impl ReleaseWriteGrant {
    /// Validates the grant invariants (`O93-1`): a server token must never carry `org.admin`,
    /// and the grant must carry `release.write` for the target `(org, project)`.
    pub fn authorize_release_write(&self, org_id: &str, project_id: &str) -> WorkflowResult<()> {
        if self.is_server_token && self.capabilities.contains("org.admin") {
            return Err(WorkflowError::Forbidden("server_token_forbids_org_admin"));
        }
        if self.org_id != org_id || self.project_id != project_id {
            return Err(WorkflowError::Forbidden("release_write_scope_mismatch"));
        }
        if !self.capabilities.contains("release.write") {
            return Err(WorkflowError::Forbidden("release_write_required"));
        }
        Ok(())
    }
}

/// Registers a release in the graph under a validated `ReleaseWriteGrant` (`O93-1`).
#[allow(clippy::too_many_arguments)]
pub fn register_release(
    graph: &mut ReleaseGraph,
    grant: &ReleaseWriteGrant,
    release_id: Id,
    org_id: Id,
    project_id: Id,
    version: &str,
    parents: Vec<Id>,
    built_at_ns: i64,
) -> WorkflowResult<ReleaseRecord> {
    let org_s = org_id.to_string();
    let proj_s = project_id.to_string();
    grant.authorize_release_write(&org_s, &proj_s)?;

    if version.is_empty() || version.len() > 256 || built_at_ns <= 0 {
        return Err(WorkflowError::Invalid("release_invalid"));
    }
    let id_s = release_id.to_string();
    let parent_strs: Vec<String> = parents.into_iter().map(|p| p.to_string()).collect();
    if let Some(existing) = graph.get(&id_s) {
        if existing.org_id == org_s
            && existing.project_id == proj_s
            && existing.version == version
            && existing.built_at_ns == built_at_ns
            && existing.parents == parent_strs
        {
            return Ok(existing.clone());
        }
        return Err(WorkflowError::conflict("release_id_conflict"));
    }

    if parent_strs.iter().any(|p| p == &id_s) {
        return Err(WorkflowError::Invalid("release_self_parent"));
    }
    let rec = ReleaseRecord {
        id: id_s.clone(),
        org_id: org_s,
        project_id: proj_s,
        version: version.to_owned(),
        parents: parent_strs,
        built_at_ns,
        deploy_timestamps_ns: Vec::new(),
    };
    graph.insert(id_s, rec.clone());
    Ok(rec)
}

/// Appends a deploy timestamp to an existing release under `release.write` (`O92-1`, `O93-1`).
pub fn record_deploy(
    graph: &mut ReleaseGraph,
    grant: &ReleaseWriteGrant,
    release_id: &str,
    deploy: DeployRecord,
) -> WorkflowResult<ReleaseRecord> {
    if deploy.deploy_id.is_empty()
        || deploy.service.is_empty()
        || deploy.environment.is_empty()
        || deploy.deployed_at_ns <= 0
    {
        return Err(WorkflowError::Invalid("deploy_invalid"));
    }
    let rec = graph
        .get_mut(release_id)
        .ok_or(WorkflowError::NotFound("release_not_found"))?;
    grant.authorize_release_write(&rec.org_id, &rec.project_id)?;
    if let Some(existing) = rec
        .deploy_timestamps_ns
        .iter()
        .find(|d| d.deploy_id == deploy.deploy_id)
    {
        if existing == &deploy {
            return Ok(rec.clone());
        }
        return Err(WorkflowError::conflict("deploy_id_conflict"));
    }
    rec.deploy_timestamps_ns.push(deploy);
    Ok(rec.clone())
}
