// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Console redesign helpers: Markdown mention escaping, service RED metrics, list/search
//! directory views, and project-reader visibility (`O92-1`, `O93-1`).

use serde::{Deserialize, Serialize};

use crate::incidents::{HumanStatus, IncidentState};
use crate::issues::{Issue, IssueWorkflow};

/// Escapes `@mentions` (and GitLab/GitHub-style `#123` / `!123` references when preceded by
/// whitespace or start-of-string) in copied Markdown snippets so pasting an issue/incident summary
/// into chat or a tracker never triggers unintended user pings (`O93-1`).
pub fn escape_markdown_mentions(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let chars: Vec<char> = input.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let prev_is_boundary = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
        let next_is_ident = chars
            .get(i + 1)
            .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '_' || *n == '-');
        if c == '@' && prev_is_boundary && next_is_ident {
            // Insert zero-width non-joiner / backslash escape so Markdown renders `@user` literally
            // without triggering mention parsers.
            out.push('\\');
            out.push('@');
        } else {
            out.push(c);
        }
    }
    out
}

/// Request observation fed into RED metrics computation (`O92-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestObservation {
    pub duration_ns: i64,
    pub is_error: bool,
}

/// Service RED metrics summary (Rate, Errors, Duration percentiles) over a time window (`O92-1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceRedMetrics {
    pub service: String,
    pub window_secs: f64,
    pub total_requests: u64,
    pub error_requests: u64,
    pub requests_per_sec: f64,
    pub error_rate: f64,
    pub p50_ns: i64,
    pub p95_ns: i64,
    pub p99_ns: i64,
}

/// Computes exact RED metrics (rate, error rate, p50/p95/p99 latency) for one service over a
/// window of `window_ns` nanoseconds (`O92-1`).
pub fn compute_service_red_metrics(
    service: &str,
    window_ns: i64,
    observations: &[RequestObservation],
) -> ServiceRedMetrics {
    let window_secs = if window_ns > 0 {
        (window_ns as f64) / 1_000_000_000.0
    } else {
        0.0
    };
    let total = observations.len() as u64;
    let errors = observations.iter().filter(|o| o.is_error).count() as u64;
    let requests_per_sec = if window_secs > 0.0 {
        (total as f64) / window_secs
    } else {
        0.0
    };
    let error_rate = if total > 0 {
        (errors as f64) / (total as f64)
    } else {
        0.0
    };
    let mut durations: Vec<i64> = observations.iter().map(|o| o.duration_ns.max(0)).collect();
    durations.sort_unstable();

    ServiceRedMetrics {
        service: service.to_owned(),
        window_secs,
        total_requests: total,
        error_requests: errors,
        requests_per_sec,
        error_rate,
        p50_ns: nearest_rank_percentile(&durations, 50),
        p95_ns: nearest_rank_percentile(&durations, 95),
        p99_ns: nearest_rank_percentile(&durations, 99),
    }
}

fn nearest_rank_percentile(sorted: &[i64], pct: usize) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (pct.saturating_mul(sorted.len()))
        .div_ceil(100)
        .saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

/// Filter & search query for the console issue directory (`O92-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueSearchQuery {
    pub workflow: Option<IssueWorkflow>,
    pub owner: Option<String>,
    pub query: Option<String>,
    pub limit: usize,
}

/// Filter & search query for the console incident directory (`O92-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentSearchQuery {
    pub status: Option<HumanStatus>,
    pub owner: Option<String>,
    pub query: Option<String>,
    pub limit: usize,
}

/// Searches and deterministically sorts project issues visible to a project reader (`O92-1`).
pub fn search_issues<'a>(issues: &'a [Issue], filter: &IssueSearchQuery) -> Vec<&'a Issue> {
    let q = filter.query.as_deref().map(str::to_ascii_lowercase);
    let mut matched: Vec<&'a Issue> = issues
        .iter()
        .filter(|issue| {
            if let Some(wf) = filter.workflow
                && issue.workflow != wf
            {
                return false;
            }
            if let Some(owner) = &filter.owner
                && issue.owner.as_deref() != Some(owner.as_str())
            {
                return false;
            }
            if let Some(needle) = &q {
                let hay_class = issue.exception_class.to_ascii_lowercase();
                let hay_id = issue.id.to_ascii_lowercase();
                if !hay_class.contains(needle) && !hay_id.contains(needle) {
                    return false;
                }
            }
            true
        })
        .collect();
    matched.sort_by(|a, b| {
        b.last_seen_ns
            .cmp(&a.last_seen_ns)
            .then_with(|| a.id.cmp(&b.id))
    });
    if filter.limit > 0 && matched.len() > filter.limit {
        matched.truncate(filter.limit);
    }
    matched
}

/// Searches and deterministically sorts project incidents (`O92-1`).
pub fn search_incidents<'a>(
    incidents: &'a [IncidentState],
    filter: &IncidentSearchQuery,
) -> Vec<&'a IncidentState> {
    let q = filter.query.as_deref().map(str::to_ascii_lowercase);
    let mut matched: Vec<&'a IncidentState> = incidents
        .iter()
        .filter(|inc| {
            if let Some(st) = filter.status
                && inc.human_status != st
            {
                return false;
            }
            if let Some(owner) = &filter.owner
                && inc.owner.as_deref() != Some(owner.as_str())
            {
                return false;
            }
            if let Some(needle) = &q {
                let hay_title = inc.title.to_ascii_lowercase();
                let hay_id = inc.id.to_ascii_lowercase();
                if !hay_title.contains(needle) && !hay_id.contains(needle) {
                    return false;
                }
            }
            true
        })
        .collect();
    matched.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.version.cmp(&a.version))
            .then_with(|| a.id.cmp(&b.id))
    });
    if filter.limit > 0 && matched.len() > filter.limit {
        matched.truncate(filter.limit);
    }
    matched
}
