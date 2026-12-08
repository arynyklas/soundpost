// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Span tree and critical-path analysis accounting for concurrency, clock uncertainty,
//! dependency vs internal spans, links, producer loss, and missing spans (`D9-3`, `R06-1`).
//!
//! Never mutates input, never recurses, and never lets wall clocks reorder causality.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::Serialize;
use sp_model::{ClockDomain, ClockStamp, ErrorOccurrence, Id, Span, SpanId, SpanStatus};

/// Maximum spans analyzed per trace. Inputs past this bound are refused, never truncated.
pub const MAX_SPANS: usize = 100_000;
/// Maximum causal depth analyzed per trace.
pub const MAX_DEPTH: usize = 10_000;
/// Delay threshold (5 s) past span end after which a reported span is classified as late.
pub const LATE_AFTER_NS: i64 = 5_000_000_000;
/// Maximum producer loss gaps reported per analysis.
pub const MAX_GAPS: usize = 100;

const MAX_CLAMPED_NS: i64 = 1i64 << 62;
const GROUP_SCAN_LIMIT: usize = 1024;

/// Typed refusals of [`critical_path`] and [`analyze`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceError {
    NoSpans,
    TooManySpans,
    TooDeep,
    MixedTraces,
    InvalidEvidence,
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TraceError::NoSpans => f.write_str("traces: no spans"),
            TraceError::TooManySpans => f.write_str("traces: too many spans"),
            TraceError::TooDeep => f.write_str("traces: trace too deep"),
            TraceError::MixedTraces => f.write_str("traces: spans belong to more than one trace"),
            TraceError::InvalidEvidence => {
                f.write_str("traces: reported times do not match the spans")
            }
        }
    }
}

impl std::error::Error for TraceError {}

/// Evidence outside the spans themselves: per-span observation times and producer loss records.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    /// Wall nanoseconds when each span was reported (0 = unknown), empty or equal length to spans.
    pub reported_wall_ns: Vec<i64>,
    /// Producer loss reports for span producers overlapping this trace.
    pub losses: Vec<ProducerLoss>,
}

/// One span reported more than [`LATE_AFTER_NS`] after it ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LateSpan {
    pub span_id: String,
    pub ended_wall_ns: i64,
    pub reported_wall_ns: i64,
    pub late_by_ns: i64,
}

/// One producer loss interval covering the trace's time window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProducerLoss {
    pub source: String,
    pub producer: String,
    pub start_ns: i64,
    pub end_ns: i64,
    pub reason: String,
    pub count: u64,
}

/// Observed duration interval in nanoseconds (`min_ns <= max_ns` whenever `known == true`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Bounds {
    pub known: bool,
    pub min_ns: i64,
    pub max_ns: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub basis: String,
}

/// Explicit span link status. Links never extend synchronous duration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LinkReport {
    pub trace_id: String,
    pub span_id: String,
    pub same_trace: bool,
    pub resolved: bool,
}

/// Report for one span in the trace.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SpanReport {
    pub span_id: String,
    pub parent_id: Option<String>,
    pub span_kind: String,
    pub operation: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependency_alias: Option<String>,
    pub start_wall_ns: i64,
    pub end_wall_ns: Option<i64>,
    pub duration: Bounds,
    pub flags: Vec<String>,
    pub sample_probability: f64,
    pub sample_decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub links: Vec<LinkReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_wall_ns: Option<i64>,
}

/// One span on a tree's critical path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Segment {
    pub span_id: String,
    pub depth: usize,
    pub self_time: Bounds,
    pub ambiguous: bool,
    pub parallel_siblings_off_path: usize,
    pub async_children_off_path: usize,
}

/// Critical-path analysis of one causal tree (either a true root or an orphan root).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TreePath {
    pub root_span_id: String,
    pub orphan: bool,
    pub duration: Bounds,
    pub segments: Vec<Segment>,
}

/// Missing or ambiguous causal edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EdgeIssue {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_span_ids: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub count: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

/// Child span whose timestamps fall outside its parent's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClockIssue {
    pub span_id: String,
    pub parent_id: String,
    pub kind: String,
    pub certain: bool,
    pub cross_domain: bool,
    pub uncertainty_ns: i64,
}

/// Head-sampling evidence across present spans.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Sampling {
    pub kept: usize,
    pub dropped: usize,
    pub min_probability: f64,
    pub sampled: bool,
    pub invalid_probability: usize,
}

/// Full trace critical-path analysis result.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PathResult {
    pub trace_id: String,
    pub span_count: usize,
    pub spans: Vec<SpanReport>,
    pub trees: Vec<TreePath>,
    pub observed: Bounds,
    pub edges: Vec<EdgeIssue>,
    pub clock_issues: Vec<ClockIssue>,
    pub unlike_clock_domains: bool,
    pub max_uncertainty_ns: i64,
    pub sampling: Sampling,
    pub late_spans: Vec<LateSpan>,
    pub producer_gaps: Vec<ProducerLoss>,
    pub complete: bool,
    pub reasons: Vec<String>,
}

/// Error-occurrence export decision proving error export is independent of trace sampling (`D9-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorExportDecision {
    pub export: bool,
    pub trace_id: Option<Id>,
    pub span_id: Option<SpanId>,
    pub trace_sampled_out: bool,
}

/// Always exports an [`ErrorOccurrence`] regardless of whether its correlated trace was sampled
/// out (`D9-3`).
pub fn evaluate_error_export(
    occ: &ErrorOccurrence,
    trace_sampled_decision: Option<bool>,
) -> ErrorExportDecision {
    ErrorExportDecision {
        export: true,
        trace_id: occ.trace_id,
        span_id: occ.span_id,
        trace_sampled_out: trace_sampled_decision == Some(false),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Interval {
    lo: i64,
    hi: i64,
}

fn clamp_u(v: u64) -> i64 {
    if v > MAX_CLAMPED_NS as u64 {
        MAX_CLAMPED_NS
    } else {
        v as i64
    }
}

fn mono_diff(t: u64, base: u64) -> i64 {
    if t >= base {
        clamp_u(t - base)
    } else {
        -clamp_u(base - t)
    }
}

fn clock_offset(t: &ClockStamp, base: &ClockStamp) -> Interval {
    if t.domain == base.domain && t.domain.is_monotonic() {
        let d = mono_diff(t.mono_ns, base.mono_ns);
        return Interval { lo: d, hi: d };
    }
    let d = t.wall_ns.saturating_sub(base.wall_ns);
    let u = clamp_u(t.uncertainty_ns).saturating_add(clamp_u(base.uncertainty_ns));
    Interval {
        lo: d.saturating_sub(u),
        hi: d.saturating_add(u),
    }
}

struct DurCalc {
    bounds: Bounds,
    iv: Interval,
    valid: bool,
    reversed: bool,
    cross: bool,
}

fn span_duration(s: &Span) -> DurCalc {
    let Some(end) = &s.end else {
        return DurCalc {
            bounds: Bounds::default(),
            iv: Interval::default(),
            valid: false,
            reversed: false,
            cross: false,
        };
    };
    if end.domain == s.start.domain && s.start.domain.is_monotonic() {
        if end.mono_ns < s.start.mono_ns {
            return DurCalc {
                bounds: Bounds::default(),
                iv: Interval::default(),
                valid: false,
                reversed: true,
                cross: false,
            };
        }
        let d = mono_diff(end.mono_ns, s.start.mono_ns);
        return DurCalc {
            bounds: Bounds {
                known: true,
                min_ns: d,
                max_ns: d,
                basis: "same_domain_monotonic".to_owned(),
            },
            iv: Interval { lo: d, hi: d },
            valid: true,
            reversed: false,
            cross: false,
        };
    }
    let iv = clock_offset(end, &s.start);
    if iv.hi < 0 {
        return DurCalc {
            bounds: Bounds::default(),
            iv,
            valid: false,
            reversed: true,
            cross: true,
        };
    }
    DurCalc {
        bounds: Bounds {
            known: true,
            min_ns: iv.lo.max(0),
            max_ns: iv.hi,
            basis: "wall_clock_with_uncertainty".to_owned(),
        },
        iv,
        valid: true,
        reversed: false,
        cross: true,
    }
}

fn span_cmp(a: &Span, b: &Span) -> Ordering {
    a.start
        .wall_ns
        .cmp(&b.start.wall_ns)
        .then_with(|| a.span_id.cmp(&b.span_id))
        .then_with(|| a.start.mono_ns.cmp(&b.start.mono_ns))
        .then_with(|| match (&a.end, &b.end) {
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(ae), Some(be)) => ae
                .wall_ns
                .cmp(&be.wall_ns)
                .then_with(|| ae.mono_ns.cmp(&be.mono_ns)),
            (None, None) => Ordering::Equal,
        })
        .then_with(|| a.operation.cmp(&b.operation))
        .then_with(|| a.status.as_str().cmp(b.status.as_str()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParentRef {
    Root,
    Node(usize),
    Ambiguous,
    Missing,
    InCycle,
}

struct Node<'a> {
    span: &'a Span,
    parent: ParentRef,
    in_cycle: bool,
    dur: Bounds,
    dur_iv: Interval,
    valid: bool,
    async_span: bool,
}

/// Analyzes the critical path of one trace without external evidence.
pub fn critical_path(spans: &[Span]) -> Result<PathResult, TraceError> {
    analyze(spans, &Evidence::default())
}

/// Analyzes the critical path of one trace together with late-arrival and producer-loss evidence.
pub fn analyze(spans: &[Span], ev: &Evidence) -> Result<PathResult, TraceError> {
    if spans.is_empty() {
        return Err(TraceError::NoSpans);
    }
    if spans.len() > MAX_SPANS {
        return Err(TraceError::TooManySpans);
    }
    if !ev.reported_wall_ns.is_empty() && ev.reported_wall_ns.len() != spans.len() {
        return Err(TraceError::InvalidEvidence);
    }
    let trace_id = spans[0].trace_id;
    for s in spans {
        if s.trace_id != trace_id {
            return Err(TraceError::MixedTraces);
        }
    }

    let mut indexed: Vec<(usize, &Span)> = spans.iter().enumerate().collect();
    indexed.sort_by(|(_, a), (_, b)| span_cmp(a, b));

    let mut counts: BTreeMap<SpanId, usize> = BTreeMap::new();
    for (_, s) in &indexed {
        *counts.entry(s.span_id).or_insert(0) += 1;
    }

    let mut reasons: BTreeSet<String> = BTreeSet::new();
    let mut domains: HashSet<ClockDomain> = HashSet::new();
    let mut max_uncertain: i64 = 0;
    let mut sampling = Sampling {
        kept: 0,
        dropped: 0,
        min_probability: 1.0,
        sampled: false,
        invalid_probability: 0,
    };

    let mut record_stamp = |c: &ClockStamp| {
        domains.insert(c.domain.clone());
        max_uncertain = max_uncertain.max(clamp_u(c.uncertainty_ns));
    };

    for (_, s) in &indexed {
        record_stamp(&s.start);
        if let Some(end) = &s.end {
            record_stamp(end);
        }
        if !s.sampled {
            sampling.dropped += 1;
            reasons.insert("head_sampled".to_owned());
        } else {
            sampling.kept += 1;
        }
        let prob = f64::from_bits(s.sample_probability_bits);
        if prob.is_nan() || prob <= 0.0 || prob > 1.0 {
            sampling.invalid_probability += 1;
            reasons.insert("sample_probability_invalid".to_owned());
        } else if prob < 1.0 {
            sampling.sampled = true;
            sampling.min_probability = sampling.min_probability.min(prob);
            reasons.insert("head_sampled".to_owned());
        }
    }

    let mut edges: Vec<EdgeIssue> = Vec::new();
    let mut late_spans: Vec<LateSpan> = Vec::new();
    let mut reports: Vec<SpanReport> = Vec::with_capacity(indexed.len());
    let mut nodes: Vec<Node<'_>> = Vec::with_capacity(indexed.len());
    let mut node_of: BTreeMap<SpanId, usize> = BTreeMap::new();
    let mut report_idx: Vec<usize> = Vec::with_capacity(indexed.len());
    let mut dup_seen: BTreeSet<SpanId> = BTreeSet::new();

    for &(orig_pos, s) in &indexed {
        let mut prob = f64::from_bits(s.sample_probability_bits);
        if prob.is_nan() || prob.is_infinite() {
            prob = 0.0;
        }
        let mut flags: Vec<String> = Vec::new();
        let mut links: Vec<LinkReport> = Vec::with_capacity(s.links.len());
        for l in &s.links {
            let same_trace = l.trace_id == trace_id;
            let resolved = same_trace && counts.contains_key(&l.span_id);
            if !same_trace {
                edges.push(EdgeIssue {
                    kind: "link_foreign_trace".to_owned(),
                    span_id: Some(s.span_id.to_string()),
                    other_span_ids: vec![l.span_id.to_string()],
                    count: 0,
                });
                reasons.insert("link_foreign_trace".to_owned());
            } else if !resolved {
                edges.push(EdgeIssue {
                    kind: "link_unresolved".to_owned(),
                    span_id: Some(s.span_id.to_string()),
                    other_span_ids: vec![l.span_id.to_string()],
                    count: 0,
                });
                reasons.insert("link_unresolved".to_owned());
            }
            links.push(LinkReport {
                trace_id: l.trace_id.to_string(),
                span_id: l.span_id.to_string(),
                same_trace,
                resolved,
            });
        }
        match s.status {
            SpanStatus::Cancelled => flags.push("cancelled".to_owned()),
            SpanStatus::Incomplete => {
                flags.push("incomplete".to_owned());
                reasons.insert("span_incomplete".to_owned());
            }
            SpanStatus::Ok | SpanStatus::Error => {}
        }
        let d = span_duration(s);
        if s.end.is_none() {
            flags.push("open".to_owned());
            reasons.insert("span_open".to_owned());
        } else if d.reversed {
            flags.push("end_before_start".to_owned());
            reasons.insert("end_before_start".to_owned());
        } else if d.cross {
            flags.push("cross_domain_duration".to_owned());
        }

        let mut reported_wall = None;
        if !ev.reported_wall_ns.is_empty() {
            let at = ev.reported_wall_ns[orig_pos];
            if at > 0 {
                reported_wall = Some(at);
                if let Some(end) = &s.end
                    && !d.reversed
                    && at > end.wall_ns.saturating_add(LATE_AFTER_NS)
                {
                    flags.push("late".to_owned());
                    late_spans.push(LateSpan {
                        span_id: s.span_id.to_string(),
                        ended_wall_ns: end.wall_ns,
                        reported_wall_ns: at,
                        late_by_ns: at.saturating_sub(end.wall_ns),
                    });
                    reasons.insert("late_spans".to_owned());
                }
            }
        }

        let is_dup = counts[&s.span_id] > 1;
        if is_dup {
            flags.push("duplicate_id".to_owned());
            if dup_seen.insert(s.span_id) {
                edges.push(EdgeIssue {
                    kind: "duplicate_span_id".to_owned(),
                    span_id: Some(s.span_id.to_string()),
                    other_span_ids: Vec::new(),
                    count: counts[&s.span_id],
                });
                reasons.insert("duplicate_span_id".to_owned());
            }
        }

        reports.push(SpanReport {
            span_id: s.span_id.to_string(),
            parent_id: s.parent_span_id.map(|p| p.to_string()),
            span_kind: s.kind.clone(),
            operation: s.operation.clone(),
            status: s.status.as_str().to_owned(),
            dependency_alias: s.dependency_alias.clone(),
            start_wall_ns: s.start.wall_ns,
            end_wall_ns: s.end.as_ref().map(|e| e.wall_ns),
            duration: d.bounds.clone(),
            flags,
            sample_probability: prob,
            sample_decision: if s.sampled {
                "keep".to_owned()
            } else {
                "drop".to_owned()
            },
            job_id: s.job_run_id.map(|id| id.to_string()),
            replay_id: s.replay_id.map(|id| id.to_string()),
            profile_id: s.profile_id.map(|id| id.to_string()),
            links,
            reported_wall_ns: reported_wall,
        });

        if !is_dup {
            node_of.insert(s.span_id, nodes.len());
            report_idx.push(reports.len() - 1);
            nodes.push(Node {
                span: s,
                parent: ParentRef::Root,
                in_cycle: false,
                dur: d.bounds,
                dur_iv: d.iv,
                valid: d.valid,
                async_span: false,
            });
        }
    }

    // Resolve parent pointers.
    for node in &mut nodes {
        node.parent = match node.span.parent_span_id {
            None => ParentRef::Root,
            Some(pid) => {
                if counts.get(&pid).copied().unwrap_or(0) > 1 {
                    ParentRef::Ambiguous
                } else if let Some(&idx) = node_of.get(&pid) {
                    ParentRef::Node(idx)
                } else {
                    ParentRef::Missing
                }
            }
        };
    }

    // Iterative cycle detection.
    let mut color = vec![0u8; nodes.len()];
    let mut path_buf: Vec<usize> = Vec::new();
    for i in 0..nodes.len() {
        if color[i] != 0 {
            continue;
        }
        path_buf.clear();
        let mut cur = Some(i);
        while let Some(idx) = cur {
            if color[idx] != 0 {
                break;
            }
            color[idx] = 1;
            path_buf.push(idx);
            cur = match nodes[idx].parent {
                ParentRef::Node(p) => Some(p),
                _ => None,
            };
        }
        if let Some(hit) = cur
            && color[hit] == 1
            && let Some(pos) = path_buf.iter().position(|&x| x == hit)
        {
            let mut members = path_buf[pos..].to_vec();
            members.sort_unstable();
            let mut ids = Vec::with_capacity(members.len().min(32));
            for &m in &members {
                nodes[m].in_cycle = true;
                if ids.len() < 32 {
                    ids.push(nodes[m].span.span_id.to_string());
                }
            }
            edges.push(EdgeIssue {
                kind: "cycle".to_owned(),
                span_id: None,
                other_span_ids: ids,
                count: members.len(),
            });
            reasons.insert("cycle".to_owned());
        }
        for &p in &path_buf {
            color[p] = 2;
        }
    }

    // Partition into roots, orphans, and child adjacency lists.
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut roots: Vec<usize> = Vec::new();
    let mut orphans: Vec<usize> = Vec::new();
    for i in 0..nodes.len() {
        if nodes[i].in_cycle {
            reports[report_idx[i]].flags.push("in_cycle".to_owned());
            continue;
        }
        match nodes[i].parent {
            ParentRef::Root => roots.push(i),
            ParentRef::Node(p) if nodes[p].in_cycle => {
                nodes[i].parent = ParentRef::InCycle;
                orphans.push(i);
            }
            ParentRef::Node(p) => children[p].push(i),
            ParentRef::Ambiguous | ParentRef::Missing | ParentRef::InCycle => orphans.push(i),
        }
    }

    for &o in &orphans {
        let (kind, reason) = match nodes[o].parent {
            ParentRef::Ambiguous => ("parent_ambiguous", "parent_ambiguous"),
            ParentRef::InCycle => ("parent_in_cycle", "cycle"),
            _ => ("missing_parent", "missing_parent"),
        };
        let other = nodes[o]
            .span
            .parent_span_id
            .map(|p| vec![p.to_string()])
            .unwrap_or_default();
        edges.push(EdgeIssue {
            kind: kind.to_owned(),
            span_id: Some(nodes[o].span.span_id.to_string()),
            other_span_ids: other,
            count: 0,
        });
        reasons.insert(reason.to_owned());
        reports[report_idx[o]].flags.push("orphan".to_owned());
    }

    if roots.len() > 1 {
        let ids = roots
            .iter()
            .take(32)
            .map(|&r| nodes[r].span.span_id.to_string())
            .collect();
        edges.push(EdgeIssue {
            kind: "multiple_roots".to_owned(),
            span_id: None,
            other_span_ids: ids,
            count: roots.len(),
        });
        reasons.insert("multiple_roots".to_owned());
    } else if roots.is_empty() {
        edges.push(EdgeIssue {
            kind: "no_root".to_owned(),
            span_id: None,
            other_span_ids: Vec::new(),
            count: 0,
        });
        reasons.insert("no_root".to_owned());
    }

    // Iterative BFS for depth limit, async tagging, dependency boundary, and clock issues.
    let mut tree_roots = Vec::with_capacity(roots.len() + orphans.len());
    tree_roots.extend_from_slice(&roots);
    tree_roots.extend_from_slice(&orphans);
    let mut depth = vec![0usize; nodes.len()];
    let mut queue = tree_roots.clone();
    let mut head = 0usize;
    while head < queue.len() {
        let i = queue[head];
        head += 1;
        if depth[i] >= MAX_DEPTH {
            return Err(TraceError::TooDeep);
        }
        for &k in &children[i] {
            depth[k] = depth[i] + 1;
            queue.push(k);
        }
    }

    let mut clock_issues: Vec<ClockIssue> = Vec::new();
    for &i in &queue {
        if let ParentRef::Node(p) = nodes[i].parent {
            let is_async = nodes[i].span.kind == "consumer" || nodes[p].span.kind == "producer";
            nodes[i].async_span = is_async;
            if is_async {
                reports[report_idx[i]].flags.push("async".to_owned());
            }
            clock_issues.extend(compute_clock_issues(&nodes[i], &nodes[p]));
        }
        if nodes[i].span.kind == "client"
            && nodes[i]
                .span
                .dependency_alias
                .as_deref()
                .is_some_and(|d| !d.is_empty())
            && children[i].is_empty()
        {
            reports[report_idx[i]]
                .flags
                .push("dependency_boundary".to_owned());
        }
    }
    for c in &clock_issues {
        if c.certain {
            reasons.insert("clock_violation".to_owned());
        } else {
            reasons.insert("clock_uncertain".to_owned());
        }
    }

    // Critical path per tree using an explicit stack (zero recursion).
    let mut trees = Vec::with_capacity(tree_roots.len());
    for &root in &tree_roots {
        let mut tp = TreePath {
            root_span_id: nodes[root].span.span_id.to_string(),
            orphan: nodes[root].parent != ParentRef::Root,
            duration: nodes[root].dur.clone(),
            segments: Vec::new(),
        };
        let mut stack: Vec<(usize, usize, bool)> = vec![(root, 0, false)];
        while let Some((n_idx, d, ambig)) = stack.pop() {
            let (mut seg, chosen) = walk_children(
                &nodes[n_idx],
                &nodes,
                &children[n_idx],
                &mut edges,
                &mut reasons,
            );
            seg.span_id = nodes[n_idx].span.span_id.to_string();
            seg.depth = d;
            seg.ambiguous = ambig;
            tp.segments.push(seg);
            for c in chosen.into_iter().rev() {
                stack.push((c.node, d + 1, c.ambiguous));
            }
        }
        trees.push(tp);
    }

    let observed = compute_observed(&trees, &nodes, &tree_roots);

    for r in &mut reports {
        r.flags.sort();
    }

    let sorted_spans: Vec<&Span> = indexed.iter().map(|(_, s)| *s).collect();
    let (producer_gaps, gaps_cut) = relevant_gaps(&ev.losses, &sorted_spans);
    if !producer_gaps.is_empty() {
        reasons.insert("producer_loss".to_owned());
    }
    if gaps_cut {
        reasons.insert("producer_loss_truncated".to_owned());
    }

    let reason_list: Vec<String> = reasons.into_iter().collect();
    let complete = reason_list.is_empty();

    Ok(PathResult {
        trace_id: trace_id.to_string(),
        span_count: indexed.len(),
        spans: reports,
        trees,
        observed,
        edges,
        clock_issues,
        unlike_clock_domains: domains.len() > 1,
        max_uncertainty_ns: max_uncertain,
        sampling,
        late_spans,
        producer_gaps,
        complete,
        reasons: reason_list,
    })
}

fn compute_clock_issues(child: &Node<'_>, parent: &Node<'_>) -> Vec<ClockIssue> {
    let mut out = Vec::new();
    let cross = child.span.start.domain != parent.span.start.domain;
    let s = clock_offset(&child.span.start, &parent.span.start);
    if s.lo < 0 {
        let u = if cross {
            clamp_u(child.span.start.uncertainty_ns)
                .saturating_add(clamp_u(parent.span.start.uncertainty_ns))
        } else {
            0
        };
        out.push(ClockIssue {
            span_id: child.span.span_id.to_string(),
            parent_id: parent.span.span_id.to_string(),
            kind: "starts_before_parent".to_owned(),
            certain: s.hi < 0,
            cross_domain: cross,
            uncertainty_ns: u,
        });
    }
    if child.valid
        && parent.valid
        && let (Some(c_end), Some(p_end)) = (&child.span.end, &parent.span.end)
    {
        let e = clock_offset(c_end, &parent.span.start);
        let pe = parent.dur_iv;
        if e.hi > pe.hi {
            let cross_end = c_end.domain != parent.span.start.domain;
            let mut u = if cross_end {
                clamp_u(c_end.uncertainty_ns)
                    .saturating_add(clamp_u(parent.span.start.uncertainty_ns))
            } else {
                0
            };
            if p_end.domain != parent.span.start.domain {
                u = u.saturating_add(clamp_u(p_end.uncertainty_ns));
            }
            out.push(ClockIssue {
                span_id: child.span.span_id.to_string(),
                parent_id: parent.span.span_id.to_string(),
                kind: "ends_after_parent".to_owned(),
                certain: e.lo > pe.hi,
                cross_domain: cross_end || c_end.domain != p_end.domain,
                uncertainty_ns: u,
            });
        }
    }
    out
}

#[derive(Clone, Copy)]
struct Cand {
    node: usize,
    s: Interval,
    e: Interval,
}

#[derive(Clone, Copy)]
struct ChosenChild {
    node: usize,
    ambiguous: bool,
}

fn walk_children(
    n: &Node<'_>,
    nodes: &[Node<'_>],
    kids: &[usize],
    edges: &mut Vec<EdgeIssue>,
    reasons: &mut BTreeSet<String>,
) -> (Segment, Vec<ChosenChild>) {
    let mut seg = Segment {
        span_id: String::new(),
        depth: 0,
        self_time: Bounds::default(),
        ambiguous: false,
        parallel_siblings_off_path: 0,
        async_children_off_path: 0,
    };
    let mut cands: Vec<Cand> = Vec::new();
    let mut width: i64 = 0;
    for &k in kids {
        let c = &nodes[k];
        if c.async_span {
            seg.async_children_off_path += 1;
            continue;
        }
        if !c.valid {
            continue;
        }
        let Some(c_end) = &c.span.end else {
            continue;
        };
        let cd = Cand {
            node: k,
            s: clock_offset(&c.span.start, &n.span.start),
            e: clock_offset(c_end, &n.span.start),
        };
        width = width.max(cd.e.hi.saturating_sub(cd.e.lo));
        cands.push(cd);
    }

    cands.sort_by_key(|a| std::cmp::Reverse(a.e.lo));
    let mut used = vec![false; cands.len()];
    let mut cursor = i64::MAX;
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut p = 0usize;
    while p < cands.len() {
        while p < cands.len() && (used[p] || cands[p].e.hi > cursor) {
            p += 1;
        }
        if p == cands.len() {
            break;
        }
        let best = cands[p];
        let mut group = vec![p];
        used[p] = true;
        let mut scanned = 0usize;
        let mut q = p + 1;
        while q < cands.len() && cands[q].e.lo.saturating_add(width) >= best.e.lo {
            scanned += 1;
            if scanned > GROUP_SCAN_LIMIT {
                break;
            }
            if !used[q] && cands[q].e.hi <= cursor && cands[q].e.hi >= best.e.lo {
                used[q] = true;
                group.push(q);
            }
            q += 1;
        }
        let mut next = cands[group[0]].s.lo;
        for &g in &group[1..] {
            next = next.min(cands[g].s.lo);
        }
        cursor = next;
        groups.push(group);
        p += 1;
    }

    let mut chosen: Vec<ChosenChild> = Vec::new();
    let mut cover_lo: i64 = 0;
    let mut cover_hi: i64 = 0;
    for mut g in groups.into_iter().rev() {
        g.sort_unstable_by_key(|&ci| cands[ci].node);
        let mut lo = i64::MAX;
        let mut hi = 0i64;
        for &ci in &g {
            let d = &nodes[cands[ci].node].dur;
            lo = lo.min(d.min_ns);
            hi = hi.max(d.max_ns);
            chosen.push(ChosenChild {
                node: cands[ci].node,
                ambiguous: g.len() > 1,
            });
        }
        cover_lo = cover_lo.saturating_add(lo);
        cover_hi = cover_hi.saturating_add(hi);
        if g.len() > 1 {
            let ids = g
                .iter()
                .take(16)
                .map(|&ci| nodes[cands[ci].node].span.span_id.to_string())
                .collect();
            edges.push(EdgeIssue {
                kind: "critical_branch_ambiguous".to_owned(),
                span_id: Some(n.span.span_id.to_string()),
                other_span_ids: ids,
                count: g.len(),
            });
            reasons.insert("critical_branch_ambiguous".to_owned());
        }
    }

    let mut off = 0usize;
    let mut uncertain = 0usize;
    for (i, c) in cands.iter().enumerate() {
        if used[i] {
            continue;
        }
        off += 1;
        if c.e.lo <= cursor && c.e.hi > cursor {
            uncertain += 1;
        }
    }
    seg.parallel_siblings_off_path = off;
    if uncertain > 0 {
        edges.push(EdgeIssue {
            kind: "sequential_order_uncertain".to_owned(),
            span_id: Some(n.span.span_id.to_string()),
            other_span_ids: Vec::new(),
            count: uncertain,
        });
        reasons.insert("sequential_order_uncertain".to_owned());
    }
    if n.valid {
        seg.self_time = Bounds {
            known: true,
            min_ns: n.dur.min_ns.saturating_sub(cover_hi).max(0),
            max_ns: n.dur.max_ns.saturating_sub(cover_lo).max(0),
            basis: n.dur.basis.clone(),
        };
    }
    (seg, chosen)
}

fn compute_observed(trees: &[TreePath], nodes: &[Node<'_>], roots: &[usize]) -> Bounds {
    if trees.is_empty() {
        return Bounds::default();
    }
    if trees.len() == 1 {
        return trees[0].duration.clone();
    }
    let mut lo = 0i64;
    let mut first = i64::MAX;
    let mut last = i64::MIN;
    for (i, t) in trees.iter().enumerate() {
        if !t.duration.known {
            return Bounds::default();
        }
        lo = lo.max(t.duration.min_ns);
        let s = nodes[roots[i]].span;
        first = first.min(
            s.start
                .wall_ns
                .saturating_sub(clamp_u(s.start.uncertainty_ns)),
        );
        if let Some(end) = &s.end {
            last = last.max(end.wall_ns.saturating_add(clamp_u(end.uncertainty_ns)));
        }
    }
    let hi = last.saturating_sub(first).max(lo);
    Bounds {
        known: true,
        min_ns: lo,
        max_ns: hi,
        basis: "wall_clock_with_uncertainty".to_owned(),
    }
}

fn relevant_gaps(losses: &[ProducerLoss], spans: &[&Span]) -> (Vec<ProducerLoss>, bool) {
    if losses.is_empty() || spans.is_empty() {
        return (Vec::new(), false);
    }
    let mut lo = spans[0].start.wall_ns;
    let mut hi = spans[0].start.wall_ns;
    for s in spans {
        lo = lo.min(s.start.wall_ns);
        hi = hi.max(s.start.wall_ns);
        if let Some(end) = &s.end {
            lo = lo.min(end.wall_ns);
            hi = hi.max(end.wall_ns);
        }
    }
    let mut out: Vec<ProducerLoss> = losses
        .iter()
        .filter(|l| l.end_ns >= lo && l.start_ns <= hi)
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.end_ns.cmp(&b.end_ns))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.producer.cmp(&b.producer))
            .then_with(|| a.reason.cmp(&b.reason))
            .then_with(|| a.count.cmp(&b.count))
    });
    if out.len() > MAX_GAPS {
        out.truncate(MAX_GAPS);
        return (out, true);
    }
    (out, false)
}
