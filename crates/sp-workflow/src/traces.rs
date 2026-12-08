// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Critical-path trace analysis and sampling-independent error occurrence evidence (`D9-3`, `R06-1`).
//!
//! Accounts for concurrency, same-domain monotonic vs cross-domain wall-clock uncertainty,
//! missing parents/orphans, cycles, duplicate span IDs, asynchronous links, and producer loss.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sp_model::{Id, SpanId};

use crate::{WorkflowError, WorkflowResult};

/// Maximum spans accepted in a single trace analysis (refused, never truncated).
pub const MAX_SPANS: usize = 100_000;
/// Maximum causal tree depth accepted in a single trace analysis.
pub const MAX_DEPTH: usize = 10_000;
/// Threshold after which a span reported late after its end time is flagged `"late"`.
pub const LATE_AFTER_NS: i64 = 5 * 60 * 1_000_000_000;

/// Clock stamp carrying wall time, optional monotonic reading, clock domain, and uncertainty bound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanClockStamp {
    pub wall_ns: i64,
    pub mono_ns: Option<i64>,
    pub domain: String,
    pub uncertainty_ns: i64,
}

/// Explicit causal link to another span (asynchronous; never extends synchronous duration).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceLink {
    pub trace_id: String,
    pub span_id: String,
}

/// Input span record for critical-path analysis.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub operation: String,
    pub status: String,
    pub dependency_alias: Option<String>,
    pub start: SpanClockStamp,
    pub end: Option<SpanClockStamp>,
    pub is_async: bool,
    pub cancelled: bool,
    pub incomplete: bool,
    pub sample_probability: f64,
    pub sample_decision: String,
    pub links: Vec<TraceLink>,
    pub reported_wall_ns: Option<i64>,
}

/// Observed duration bounds in nanoseconds (`min_ns <= max_ns` whenever `known` is true).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurationBounds {
    pub known: bool,
    pub min_ns: i64,
    pub max_ns: i64,
    pub basis: DurationBasis,
}

/// Evidence basis for a duration bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DurationBasis {
    Unknown,
    SameDomainMonotonic,
    WallClockWithUncertainty,
}

/// Resolved report for a single span link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReport {
    pub trace_id: String,
    pub span_id: String,
    pub same_trace: bool,
    pub resolved: bool,
}

/// Analysis report for one span.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpanReport {
    pub span_id: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub operation: String,
    pub status: String,
    pub dependency_alias: Option<String>,
    pub start_wall_ns: i64,
    pub end_wall_ns: Option<i64>,
    pub duration: DurationBounds,
    pub flags: Vec<String>,
    pub sample_probability: f64,
    pub sample_decision: String,
    pub links: Vec<LinkReport>,
    pub reported_wall_ns: Option<i64>,
}

/// One segment along a causal tree's critical path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriticalSegment {
    pub span_id: String,
    pub depth: usize,
    pub self_bounds: DurationBounds,
    pub ambiguous: bool,
    pub parallel_siblings_off_path: usize,
    pub async_children_off_path: usize,
}

/// Critical path for one causal tree (either a root or an orphan whose parent is missing/cyclic).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeCriticalPath {
    pub root_span_id: String,
    pub orphan: bool,
    pub duration: DurationBounds,
    pub segments: Vec<CriticalSegment>,
}

/// Structural causal edge issue detected in the trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeIssue {
    pub kind: String,
    pub span_id: Option<String>,
    pub other_span_ids: Vec<String>,
}

/// Cross-clock or causal-time anomaly between a child and its parent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockIssue {
    pub span_id: String,
    pub parent_id: String,
    pub kind: String,
    pub certain: bool,
    pub cross_domain: bool,
    pub uncertainty_ns: i64,
}

/// Summary of head-sampling evidence across present spans.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SamplingSummary {
    pub kept: usize,
    pub dropped: usize,
    pub min_probability: f64,
    pub sampled: bool,
    pub invalid_probability: usize,
}

/// Complete critical-path trace analysis result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CriticalPathReport {
    pub trace_id: String,
    pub span_count: usize,
    pub spans: Vec<SpanReport>,
    pub trees: Vec<TreeCriticalPath>,
    pub observed: DurationBounds,
    pub edges: Vec<EdgeIssue>,
    pub clock_issues: Vec<ClockIssue>,
    pub unlike_clock_domains: bool,
    pub max_uncertainty_ns: i64,
    pub sampling: SamplingSummary,
    pub late_span_ids: Vec<String>,
}

/// Sampling-independent error occurrence export envelope (`D9-3`, `R06-1`).
///
/// Error occurrences are exported regardless of whether their enclosing trace was head-sampled
/// (`trace_sampled_in = false` still exports the error with optional trace/span correlation IDs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedErrorOccurrence {
    pub occurrence_id: String,
    pub org_id: String,
    pub project_id: String,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub trace_sampled_in: bool,
    pub exception_class: String,
    pub error_code: Option<String>,
    pub observed_ns: i64,
}

/// Exports an error occurrence independently of trace head-sampling (`D9-3`).
#[allow(clippy::too_many_arguments)]
pub fn export_error_independent_of_sampling(
    occurrence_id: Id,
    org_id: Id,
    project_id: Id,
    trace_id: Option<Id>,
    span_id: Option<SpanId>,
    trace_sampled_in: bool,
    exception_class: &str,
    error_code: Option<&str>,
    observed_ns: i64,
) -> WorkflowResult<ExportedErrorOccurrence> {
    if exception_class.is_empty() || observed_ns <= 0 {
        return Err(WorkflowError::Invalid("invalid_error_occurrence"));
    }
    Ok(ExportedErrorOccurrence {
        occurrence_id: occurrence_id.to_string(),
        org_id: org_id.to_string(),
        project_id: project_id.to_string(),
        trace_id: trace_id.map(|id| id.to_string()),
        span_id: span_id.map(|id| id.to_string()),
        trace_sampled_in,
        exception_class: exception_class.to_owned(),
        error_code: error_code.map(str::to_owned),
        observed_ns,
    })
}

/// Computes exact or uncertainty-bounded duration for one span.
pub fn span_duration_bounds(
    start: &SpanClockStamp,
    end: Option<&SpanClockStamp>,
) -> DurationBounds {
    let Some(end) = end else {
        return DurationBounds {
            known: false,
            min_ns: 0,
            max_ns: 0,
            basis: DurationBasis::Unknown,
        };
    };
    if !start.domain.is_empty()
        && start.domain == end.domain
        && let (Some(sm), Some(em)) = (start.mono_ns, end.mono_ns)
    {
        if em < sm {
            return DurationBounds {
                known: false,
                min_ns: 0,
                max_ns: 0,
                basis: DurationBasis::Unknown,
            };
        }
        let d = em.saturating_sub(sm);
        return DurationBounds {
            known: true,
            min_ns: d,
            max_ns: d,
            basis: DurationBasis::SameDomainMonotonic,
        };
    }
    let raw = end.wall_ns.saturating_sub(start.wall_ns);
    let unc = start
        .uncertainty_ns
        .max(0)
        .saturating_add(end.uncertainty_ns.max(0));
    if raw + unc < 0 {
        return DurationBounds {
            known: false,
            min_ns: 0,
            max_ns: 0,
            basis: DurationBasis::Unknown,
        };
    }
    DurationBounds {
        known: true,
        min_ns: (raw - unc).max(0),
        max_ns: (raw + unc).max(0),
        basis: DurationBasis::WallClockWithUncertainty,
    }
}

/// Analyzes a set of spans belonging to a single trace and computes critical path(s),
/// concurrency off-path counts, clock uncertainty anomalies, missing parents, and cycles.
pub fn analyze_critical_path(spans: &[TraceSpan]) -> WorkflowResult<CriticalPathReport> {
    if spans.is_empty() {
        return Err(WorkflowError::Invalid("traces_no_spans"));
    }
    if spans.len() > MAX_SPANS {
        return Err(WorkflowError::Quota("traces_too_many_spans"));
    }

    let trace_id = spans[0].trace_id.clone();
    if trace_id.is_empty() {
        return Err(WorkflowError::Invalid("traces_missing_trace_id"));
    }

    let mut id_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut domains: BTreeSet<&str> = BTreeSet::new();
    let mut max_uncertainty_ns: i64 = 0;

    for s in spans {
        if s.trace_id != trace_id {
            return Err(WorkflowError::Invalid("traces_mixed_traces"));
        }
        if s.span_id.is_empty() {
            return Err(WorkflowError::Invalid("traces_missing_span_id"));
        }
        *id_counts.entry(s.span_id.as_str()).or_insert(0) += 1;
        if !s.start.domain.is_empty() {
            domains.insert(s.start.domain.as_str());
        }
        max_uncertainty_ns = max_uncertainty_ns.max(s.start.uncertainty_ns.max(0));
        if let Some(end) = &s.end {
            if !end.domain.is_empty() {
                domains.insert(end.domain.as_str());
            }
            max_uncertainty_ns = max_uncertainty_ns.max(end.uncertainty_ns.max(0));
        }
    }

    let mut edges = Vec::new();
    let mut unique_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, s) in spans.iter().enumerate() {
        if id_counts[s.span_id.as_str()] == 1 {
            unique_by_id.insert(s.span_id.as_str(), idx);
        }
    }
    for (&sid, &count) in &id_counts {
        if count > 1 {
            edges.push(EdgeIssue {
                kind: "duplicate_span_id".to_owned(),
                span_id: Some(sid.to_owned()),
                other_span_ids: Vec::new(),
            });
        }
    }

    // Build parent -> children map and detect missing/ambiguous parents.
    let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut roots: Vec<(usize, bool)> = Vec::new(); // (idx, is_orphan)
    let mut clock_issues = Vec::new();
    let mut orphan_indices: BTreeSet<usize> = BTreeSet::new();

    for (idx, s) in spans.iter().enumerate() {
        match &s.parent_id {
            None => roots.push((idx, false)),
            Some(pid) => {
                if pid == &s.span_id {
                    edges.push(EdgeIssue {
                        kind: "cycle".to_owned(),
                        span_id: Some(s.span_id.clone()),
                        other_span_ids: vec![pid.clone()],
                    });
                    orphan_indices.insert(idx);
                    roots.push((idx, true));
                } else if id_counts.get(pid.as_str()).copied().unwrap_or(0) > 1 {
                    edges.push(EdgeIssue {
                        kind: "parent_ambiguous".to_owned(),
                        span_id: Some(s.span_id.clone()),
                        other_span_ids: vec![pid.clone()],
                    });
                    orphan_indices.insert(idx);
                    roots.push((idx, true));
                } else if let Some(&pidx) = unique_by_id.get(pid.as_str()) {
                    children.entry(pidx).or_default().push(idx);
                    check_parent_child_clocks(s, &spans[pidx], &mut clock_issues);
                } else {
                    edges.push(EdgeIssue {
                        kind: "missing_parent".to_owned(),
                        span_id: Some(s.span_id.clone()),
                        other_span_ids: vec![pid.clone()],
                    });
                    orphan_indices.insert(idx);
                    roots.push((idx, true));
                }
            }
        }
    }

    // Cycle detection across all spans; break cycles cleanly and mark cycle members.
    let mut in_cycle: BTreeSet<usize> = BTreeSet::new();
    let mut color = vec![0u8; spans.len()]; // 0=unvisited, 1=visiting, 2=done
    for i in 0..spans.len() {
        if color[i] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, bool)> = vec![(i, false)];
        while let Some((u, exiting)) = stack.pop() {
            if exiting {
                color[u] = 2;
                continue;
            }
            if color[u] == 2 {
                continue;
            }
            color[u] = 1;
            stack.push((u, true));
            if let Some(ch) = children.get(&u) {
                for &v in ch {
                    if color[v] == 1 {
                        in_cycle.insert(u);
                        in_cycle.insert(v);
                        edges.push(EdgeIssue {
                            kind: "cycle".to_owned(),
                            span_id: Some(spans[v].span_id.clone()),
                            other_span_ids: vec![spans[u].span_id.clone()],
                        });
                    } else if color[v] == 0 {
                        stack.push((v, false));
                    }
                }
            }
        }
    }

    let real_roots: Vec<usize> = roots
        .iter()
        .filter(|(_, orphan)| !orphan)
        .map(|(i, _)| *i)
        .collect();
    if real_roots.len() > 1 {
        edges.push(EdgeIssue {
            kind: "multiple_roots".to_owned(),
            span_id: None,
            other_span_ids: real_roots
                .iter()
                .map(|&i| spans[i].span_id.clone())
                .collect(),
        });
    } else if real_roots.is_empty() {
        edges.push(EdgeIssue {
            kind: "no_root".to_owned(),
            span_id: None,
            other_span_ids: Vec::new(),
        });
    }

    // Build per-span reports and sampling summary.
    let mut span_reports = Vec::with_capacity(spans.len());
    let mut durations = Vec::with_capacity(spans.len());
    let mut late_span_ids = Vec::new();
    let mut sampling = SamplingSummary {
        kept: 0,
        dropped: 0,
        min_probability: 1.0,
        sampled: false,
        invalid_probability: 0,
    };

    for (idx, s) in spans.iter().enumerate() {
        let dur = span_duration_bounds(&s.start, s.end.as_ref());
        durations.push(dur);
        let mut flags = Vec::new();
        if s.end.is_none() {
            flags.push("open".to_owned());
        } else if !dur.known {
            flags.push("end_before_start".to_owned());
        }
        if dur.basis == DurationBasis::WallClockWithUncertainty {
            flags.push("cross_domain_duration".to_owned());
        }
        if s.dependency_alias.is_some() {
            flags.push("dependency_boundary".to_owned());
        }
        if s.cancelled {
            flags.push("cancelled".to_owned());
        }
        if s.incomplete {
            flags.push("incomplete".to_owned());
        }
        if s.is_async {
            flags.push("async".to_owned());
        }
        if id_counts[s.span_id.as_str()] > 1 {
            flags.push("duplicate_id".to_owned());
        }
        if in_cycle.contains(&idx) {
            flags.push("in_cycle".to_owned());
        }
        if orphan_indices.contains(&idx) {
            flags.push("orphan".to_owned());
        }
        if let (Some(end), Some(rep)) = (&s.end, s.reported_wall_ns)
            && rep.saturating_sub(end.wall_ns) > LATE_AFTER_NS
        {
            flags.push("late".to_owned());
            late_span_ids.push(s.span_id.clone());
        }
        flags.sort();

        if s.sample_decision == "dropped" {
            sampling.dropped += 1;
        } else {
            sampling.kept += 1;
        }
        if !s.sample_probability.is_finite()
            || s.sample_probability < 0.0
            || s.sample_probability > 1.0
        {
            sampling.invalid_probability += 1;
        } else {
            if s.sample_probability < 1.0 {
                sampling.sampled = true;
            }
            if s.sample_probability < sampling.min_probability {
                sampling.min_probability = s.sample_probability;
            }
        }

        let mut link_reports = Vec::with_capacity(s.links.len());
        for l in &s.links {
            let same_trace = l.trace_id == trace_id;
            let resolved = same_trace && unique_by_id.contains_key(l.span_id.as_str());
            if !same_trace {
                edges.push(EdgeIssue {
                    kind: "link_foreign_trace".to_owned(),
                    span_id: Some(s.span_id.clone()),
                    other_span_ids: vec![l.span_id.clone()],
                });
            } else if !resolved {
                edges.push(EdgeIssue {
                    kind: "link_unresolved".to_owned(),
                    span_id: Some(s.span_id.clone()),
                    other_span_ids: vec![l.span_id.clone()],
                });
            }
            link_reports.push(LinkReport {
                trace_id: l.trace_id.clone(),
                span_id: l.span_id.clone(),
                same_trace,
                resolved,
            });
        }

        span_reports.push(SpanReport {
            span_id: s.span_id.clone(),
            parent_id: s.parent_id.clone(),
            kind: s.kind.clone(),
            operation: s.operation.clone(),
            status: s.status.clone(),
            dependency_alias: s.dependency_alias.clone(),
            start_wall_ns: s.start.wall_ns,
            end_wall_ns: s.end.as_ref().map(|e| e.wall_ns),
            duration: dur,
            flags,
            sample_probability: s.sample_probability,
            sample_decision: s.sample_decision.clone(),
            links: link_reports,
            reported_wall_ns: s.reported_wall_ns,
        });
    }

    // Compute critical path for each tree root (and orphan root).
    let mut trees = Vec::new();
    for &(root_idx, is_orphan) in &roots {
        let mut segments = Vec::new();
        let mut visited = BTreeSet::new();
        build_critical_path(
            root_idx,
            0,
            false,
            spans,
            &durations,
            &children,
            &in_cycle,
            &mut visited,
            &mut segments,
            &mut edges,
        )?;
        trees.push(TreeCriticalPath {
            root_span_id: spans[root_idx].span_id.clone(),
            orphan: is_orphan,
            duration: durations[root_idx],
            segments,
        });
    }

    // Observed overall trace span envelope.
    let min_start = spans.iter().map(|s| s.start.wall_ns).min().unwrap_or(0);
    let max_end = spans
        .iter()
        .filter_map(|s| s.end.as_ref().map(|e| e.wall_ns))
        .max();
    let observed = match max_end {
        Some(end) if end >= min_start => DurationBounds {
            known: true,
            min_ns: (end - min_start - 2 * max_uncertainty_ns).max(0),
            max_ns: (end - min_start + 2 * max_uncertainty_ns).max(0),
            basis: if domains.len() <= 1 && max_uncertainty_ns == 0 {
                DurationBasis::SameDomainMonotonic
            } else {
                DurationBasis::WallClockWithUncertainty
            },
        },
        _ => DurationBounds {
            known: false,
            min_ns: 0,
            max_ns: 0,
            basis: DurationBasis::Unknown,
        },
    };

    Ok(CriticalPathReport {
        trace_id,
        span_count: spans.len(),
        spans: span_reports,
        trees,
        observed,
        edges,
        clock_issues,
        unlike_clock_domains: domains.len() > 1,
        max_uncertainty_ns,
        sampling,
        late_span_ids,
    })
}

fn check_parent_child_clocks(
    child: &TraceSpan,
    parent: &TraceSpan,
    clock_issues: &mut Vec<ClockIssue>,
) {
    let cross_domain = child.start.domain != parent.start.domain;
    let unc = child
        .start
        .uncertainty_ns
        .max(0)
        .saturating_add(parent.start.uncertainty_ns.max(0));
    if child.start.wall_ns < parent.start.wall_ns {
        let certain = !cross_domain || (parent.start.wall_ns - child.start.wall_ns) > unc;
        clock_issues.push(ClockIssue {
            span_id: child.span_id.clone(),
            parent_id: parent.span_id.clone(),
            kind: "starts_before_parent".to_owned(),
            certain,
            cross_domain,
            uncertainty_ns: unc,
        });
    }
    if let (Some(ce), Some(pe)) = (&child.end, &parent.end)
        && ce.wall_ns > pe.wall_ns
    {
        let end_unc = ce
            .uncertainty_ns
            .max(0)
            .saturating_add(pe.uncertainty_ns.max(0));
        let end_cross = ce.domain != pe.domain;
        let certain = !end_cross || (ce.wall_ns - pe.wall_ns) > end_unc;
        clock_issues.push(ClockIssue {
            span_id: child.span_id.clone(),
            parent_id: parent.span_id.clone(),
            kind: "ends_after_parent".to_owned(),
            certain,
            cross_domain: end_cross,
            uncertainty_ns: end_unc,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn build_critical_path(
    idx: usize,
    depth: usize,
    is_ambiguous: bool,
    spans: &[TraceSpan],
    durations: &[DurationBounds],
    children: &BTreeMap<usize, Vec<usize>>,
    in_cycle: &BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
    segments: &mut Vec<CriticalSegment>,
    edges: &mut Vec<EdgeIssue>,
) -> WorkflowResult<()> {
    if depth > MAX_DEPTH {
        return Err(WorkflowError::Quota("traces_too_deep"));
    }
    if !visited.insert(idx) {
        return Ok(());
    }
    let ch = children.get(&idx).map(Vec::as_slice).unwrap_or(&[]);
    let mut sync_children = Vec::new();
    let mut async_count = 0usize;
    for &c in ch {
        if in_cycle.contains(&c) {
            continue;
        }
        if spans[c].is_async {
            async_count += 1;
        } else {
            sync_children.push(c);
        }
    }

    // Partition synchronous children into overlapping concurrent waves by start/end wall interval.
    sync_children.sort_by_key(|&c| (spans[c].start.wall_ns, spans[c].span_id.as_str()));
    let mut chosen_children = Vec::new();
    let mut ambiguous_set = BTreeSet::new();
    let mut parallel_off_path = 0usize;

    let mut i = 0;
    while i < sync_children.len() {
        let mut group = vec![sync_children[i]];
        let mut group_end = spans[sync_children[i]]
            .end
            .as_ref()
            .map(|e| e.wall_ns)
            .unwrap_or(spans[sync_children[i]].start.wall_ns);
        let mut j = i + 1;
        while j < sync_children.len() {
            let nxt = sync_children[j];
            if spans[nxt].start.wall_ns < group_end {
                group.push(nxt);
                let ne = spans[nxt]
                    .end
                    .as_ref()
                    .map(|e| e.wall_ns)
                    .unwrap_or(spans[nxt].start.wall_ns);
                if ne > group_end {
                    group_end = ne;
                }
                j += 1;
            } else {
                break;
            }
        }

        // Within a concurrent group, pick the child with the largest max duration; flag ambiguity
        // when another sibling's uncertainty interval overlaps the winner's min..=max duration.
        let mut winner = group[0];
        for &cand in &group[1..] {
            let wd = durations[winner];
            let cd = durations[cand];
            if (cd.known && !wd.known)
                || (cd.known && wd.known && cd.max_ns > wd.max_ns)
                || (cd.known
                    && wd.known
                    && cd.max_ns == wd.max_ns
                    && spans[cand].span_id < spans[winner].span_id)
            {
                winner = cand;
            }
        }
        let wd = durations[winner];
        let mut ambiguous_peers = Vec::new();
        for &cand in &group {
            if cand == winner {
                continue;
            }
            parallel_off_path += 1;
            let cd = durations[cand];
            if wd.known && cd.known && cd.max_ns >= wd.min_ns {
                ambiguous_set.insert(winner);
                ambiguous_peers.push(spans[cand].span_id.clone());
            }
        }
        if !ambiguous_peers.is_empty() {
            edges.push(EdgeIssue {
                kind: "critical_branch_ambiguous".to_owned(),
                span_id: Some(spans[winner].span_id.clone()),
                other_span_ids: ambiguous_peers,
            });
        }
        chosen_children.push(winner);
        i = j;
    }

    // Subtract chosen synchronous children's durations from parent to estimate self time.
    let parent_dur = durations[idx];
    let child_min_sum: i64 = chosen_children
        .iter()
        .filter(|&&c| durations[c].known)
        .map(|&c| durations[c].min_ns)
        .sum();
    let child_max_sum: i64 = chosen_children
        .iter()
        .filter(|&&c| durations[c].known)
        .map(|&c| durations[c].max_ns)
        .sum();
    let self_bounds = if parent_dur.known {
        DurationBounds {
            known: true,
            min_ns: parent_dur.min_ns.saturating_sub(child_max_sum).max(0),
            max_ns: parent_dur.max_ns.saturating_sub(child_min_sum).max(0),
            basis: parent_dur.basis,
        }
    } else {
        parent_dur
    };

    segments.push(CriticalSegment {
        span_id: spans[idx].span_id.clone(),
        depth,
        self_bounds,
        ambiguous: is_ambiguous,
        parallel_siblings_off_path: parallel_off_path,
        async_children_off_path: async_count,
    });

    for child_idx in chosen_children {
        build_critical_path(
            child_idx,
            depth + 1,
            ambiguous_set.contains(&child_idx),
            spans,
            durations,
            children,
            in_cycle,
            visited,
            segments,
            edges,
        )?;
    }
    Ok(())
}
