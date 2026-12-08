// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Deterministic job reducer, pinned-timezone DST schedule keys, clock-skew rejection,
//! immutable terminal attempts checked at proposal and apply, and per-record job book
//! (`C07-5`, `D9-6`, `O26-1`, `O37-1`, `O84-2`, `O85-2`, `P-ingest-2`, `R06-1`, `R12-1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sp_model::timezone::{LocalResolution, Zone};

use crate::{WorkflowError, WorkflowResult};

/// Maximum applied events per attempt.
pub const MAX_EVENTS_PER_ATTEMPT: usize = 32;
/// Maximum attempts per run.
pub const MAX_ATTEMPTS_PER_RUN: usize = 32;
/// Maximum retained runs per job before deterministic eviction of oldest runs.
pub const MAX_RETAINED_RUNS: usize = 256;
/// Maximum retained attempts per job before eviction.
pub const MAX_RETAINED_ATTEMPTS: usize = 1024;
/// Default maximum allowed clock skew for incoming job events (`O26-1`): 5 minutes.
pub const DEFAULT_MAX_CLOCK_SKEW_NS: i64 = 5 * 60 * 1_000_000_000;
/// Default grace window before a missing scheduled run is flagged missed: 5 minutes.
pub const DEFAULT_GRACE_NS: i64 = 5 * 60 * 1_000_000_000;

/// Overlap handling policy when a scheduled occurrence fires while a prior run is still active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    #[default]
    Allow,
    Skip,
    Replace,
    Queue,
}

/// DST spring-forward gap policy when a wall-clock schedule falls inside a non-existent local hour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DstGapPolicy {
    /// Shift execution to the first valid instant after the gap (`next_valid_unix_secs`).
    #[default]
    ShiftForward,
    /// Skip the non-existent occurrence completely.
    Skip,
}

/// DST fall-back fold policy when a wall-clock schedule occurs twice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DstFoldPolicy {
    /// Fire once on the first occurrence (`fold = 0`, pre-transition DST).
    #[default]
    First,
    /// Fire once on the second occurrence (`fold = 1`, post-transition standard time).
    Second,
    /// Fire on both folds with distinct schedule keys `(utc_fold0, zone, 0)` and `(utc_fold1, zone, 1)`.
    Both,
}

/// Cancellation default when an active run exceeds its deadline or is superseded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancellationPolicy {
    #[default]
    MarkCancelled,
    KeepRunning,
}

/// Deterministic job definition (`C07-5`, `D9-6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobDefinition {
    pub job_id: String,
    pub org_id: String,
    pub project_id: String,
    pub name: String,
    pub zone: String,
    pub overlap: OverlapPolicy,
    pub dst_gap: DstGapPolicy,
    pub dst_fold: DstFoldPolicy,
    pub grace_ns: i64,
    pub cancellation: CancellationPolicy,
}

/// Canonical schedule key `(utc_instant_ns, zone, fold)` (`C07-5`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScheduleKey {
    pub utc_instant_ns: i64,
    pub zone: String,
    /// `0` for unique or first fall-back fold; `1` for second fall-back fold.
    pub fold: u8,
}

impl ScheduleKey {
    /// Formats the canonical wire string `"sched:<utc_ns>:<zone>:<fold>"`.
    pub fn to_wire(&self) -> String {
        format!("sched:{}:{}:{}", self.utc_instant_ns, self.zone, self.fold)
    }

    /// Parses a canonical schedule key wire string and validates the zone against `sp_model::timezone`.
    pub fn parse_wire(s: &str) -> WorkflowResult<Self> {
        let rest = s
            .strip_prefix("sched:")
            .ok_or(WorkflowError::Invalid("job_schedule_key_prefix"))?;
        let (ts_str, rest) = rest
            .split_once(':')
            .ok_or(WorkflowError::Invalid("job_schedule_key_format"))?;
        let (zone, fold_str) = rest
            .rsplit_once(':')
            .ok_or(WorkflowError::Invalid("job_schedule_key_format"))?;
        let utc_instant_ns: i64 = ts_str
            .parse()
            .map_err(|_| WorkflowError::Invalid("job_schedule_key_ts"))?;
        let fold: u8 = fold_str
            .parse()
            .map_err(|_| WorkflowError::Invalid("job_schedule_key_fold"))?;
        if fold > 1 || zone.is_empty() {
            return Err(WorkflowError::Invalid("job_schedule_key_invalid"));
        }
        Zone::load(zone).map_err(|_| WorkflowError::Invalid("job_schedule_unknown_zone"))?;
        Ok(Self {
            utc_instant_ns,
            zone: zone.to_owned(),
            fold,
        })
    }
}

/// Resolves a local wall-clock schedule `(year, month, day, hour, min, sec)` in `zone_name`
/// using the pinned `sp_model::timezone` database (`C07-5`, `O68-1`), handling DST spring-forward
/// gaps and fall-back folds deterministically.
#[allow(clippy::too_many_arguments)]
pub fn resolve_schedule_keys(
    zone_name: &str,
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
    gap_policy: DstGapPolicy,
    fold_policy: DstFoldPolicy,
) -> WorkflowResult<Vec<ScheduleKey>> {
    let zone =
        Zone::load(zone_name).map_err(|_| WorkflowError::Invalid("job_schedule_unknown_zone"))?;
    let res = zone
        .resolve_local(year, month, day, hour, min, sec)
        .map_err(|_| WorkflowError::Invalid("job_schedule_invalid_datetime"))?;
    let canonical_zone = zone.name().to_owned();
    let keys = match res {
        LocalResolution::Unique(ts) => vec![ScheduleKey {
            utc_instant_ns: ts.saturating_mul(1_000_000_000),
            zone: canonical_zone,
            fold: 0,
        }],
        LocalResolution::Gap {
            next_valid_unix_secs,
            ..
        } => match gap_policy {
            DstGapPolicy::ShiftForward => vec![ScheduleKey {
                utc_instant_ns: next_valid_unix_secs.saturating_mul(1_000_000_000),
                zone: canonical_zone,
                fold: 0,
            }],
            DstGapPolicy::Skip => Vec::new(),
        },
        LocalResolution::Ambiguous { fold0, fold1 } => match fold_policy {
            DstFoldPolicy::First => vec![ScheduleKey {
                utc_instant_ns: fold0.saturating_mul(1_000_000_000),
                zone: canonical_zone,
                fold: 0,
            }],
            DstFoldPolicy::Second => vec![ScheduleKey {
                utc_instant_ns: fold1.saturating_mul(1_000_000_000),
                zone: canonical_zone,
                fold: 1,
            }],
            DstFoldPolicy::Both => vec![
                ScheduleKey {
                    utc_instant_ns: fold0.saturating_mul(1_000_000_000),
                    zone: canonical_zone.clone(),
                    fold: 0,
                },
                ScheduleKey {
                    utc_instant_ns: fold1.saturating_mul(1_000_000_000),
                    zone: canonical_zone,
                    fold: 1,
                },
            ],
        },
    };
    Ok(keys)
}

/// Attempt lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Started,
    Succeeded,
    Failed,
    Cancelled,
}

impl AttemptState {
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Started)
    }
}

/// Derived run status (preserves failed attempt history via `Recovered`, `D9-6`, `R12-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Succeeded,
    /// A later retry succeeded after one or more earlier failed attempts (failures preserved!).
    Recovered,
    Failed,
    Cancelled,
}

/// Current operational health of a job (`C07-5`, `D9-6`: absent SDK data is `Unknown`,
/// and current health is never conflated with historical failure).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobHealth {
    /// Absent SDK data or no terminal/active run evidence.
    #[default]
    Unknown,
    Healthy,
    Running,
    Degraded,
    Failing,
    Cancelled,
}

/// Incoming SDK job-attempt event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobAttemptEvent {
    pub job_id: String,
    pub run_id: String,
    pub attempt_id: String,
    pub schedule_key: String,
    pub producer_epoch: String,
    pub sequence: u64,
    pub ordinal: u32,
    pub observed_ns: i64,
    pub state: AttemptState,
    pub terminal_ns: Option<i64>,
    pub cause_trace: Option<String>,
    pub cause_error: Option<String>,
}

/// Immutable terminal outcome of an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOutcome {
    pub state: AttemptState,
    pub at_ns: i64,
}

/// Recorded applied event on an attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedAttemptEvent {
    pub producer_epoch: String,
    pub sequence: u64,
    pub state: AttemptState,
    pub terminal_ns: Option<i64>,
}

/// Immutable attempt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub id: String,
    pub run_id: String,
    pub ordinal: u32,
    pub observed_ns: i64,
    pub started: bool,
    pub terminal: Option<TerminalOutcome>,
    pub cause_trace: Option<String>,
    pub cause_error: Option<String>,
    pub events: Vec<AppliedAttemptEvent>,
}

impl Attempt {
    pub fn effective_state(&self) -> AttemptState {
        self.terminal
            .map(|t| t.state)
            .unwrap_or(AttemptState::Started)
    }
}

/// Run record grouping one or more ordered attempts for one schedule occurrence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRun {
    pub id: String,
    pub schedule_key: String,
    pub scheduled_at_ns: Option<i64>,
    pub started_ns: i64,
    pub attempts: Vec<String>,
    pub final_attempt: String,
    pub status: RunStatus,
    pub recovered: bool,
    pub failed_attempt_count: usize,
}

/// Compaction watermark tracking evicted historical runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCompaction {
    pub evicted_runs: u64,
    pub through_ns: i64,
}

/// Outcome of reducing one job-attempt event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReduceOutcome {
    Applied,
    Duplicate,
    Ignored,
}

/// Authoritative per-job reduced state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobState {
    pub job_id: String,
    pub runs: BTreeMap<String, JobRun>,
    pub attempts: BTreeMap<String, Attempt>,
    pub compaction: JobCompaction,
    pub current_health: JobHealth,
    pub historical_failures: u64,
}

impl JobState {
    pub fn new(job_id: &str) -> Self {
        Self {
            job_id: job_id.to_owned(),
            runs: BTreeMap::new(),
            attempts: BTreeMap::new(),
            compaction: JobCompaction::default(),
            current_health: JobHealth::Unknown,
            historical_failures: 0,
        }
    }

    /// Evaluates whether an active run conflicts with `overlap` policy for a new occurrence.
    pub fn evaluate_overlap(&self, policy: OverlapPolicy) -> OverlapDecision {
        let has_active = self.runs.values().any(|r| r.status == RunStatus::Running);
        if !has_active {
            return OverlapDecision::Start;
        }
        match policy {
            OverlapPolicy::Allow => OverlapDecision::Start,
            OverlapPolicy::Skip => OverlapDecision::Skip,
            OverlapPolicy::Replace => OverlapDecision::CancelActiveAndStart,
            OverlapPolicy::Queue => OverlapDecision::Queue,
        }
    }

    /// Checks whether a scheduled occurrence missed its grace period without starting (`C07-5`).
    pub fn is_missed(&self, schedule_key: &ScheduleKey, grace_ns: i64, now_ns: i64) -> bool {
        let wire = schedule_key.to_wire();
        let seen = self.runs.values().any(|r| r.schedule_key == wire);
        !seen && now_ns > schedule_key.utc_instant_ns.saturating_add(grace_ns.max(0))
    }
}

/// Result of overlap policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlapDecision {
    Start,
    Skip,
    CancelActiveAndStart,
    Queue,
}

/// Validates clock skew on an incoming job event against `reference_now_ns` (`O26-1`).
pub fn validate_clock_skew(
    event: &JobAttemptEvent,
    reference_now_ns: i64,
    max_skew_ns: i64,
) -> WorkflowResult<()> {
    if reference_now_ns <= 0 || max_skew_ns < 0 {
        return Err(WorkflowError::Invalid("job_clock_skew_invalid_bounds"));
    }
    if event.observed_ns > reference_now_ns.saturating_add(max_skew_ns) {
        return Err(WorkflowError::Invalid("job_event_clock_skew_future"));
    }
    if let Some(term) = event.terminal_ns {
        if term < event.observed_ns {
            return Err(WorkflowError::Invalid("job_event_terminal_before_observed"));
        }
        if term > reference_now_ns.saturating_add(max_skew_ns) {
            return Err(WorkflowError::Invalid(
                "job_event_terminal_clock_skew_future",
            ));
        }
    }
    Ok(())
}

/// Proposal-time validation checking terminal attempt immutability under the exact same ordering
/// rule enforced at apply (`P-ingest-2`).
pub fn validate_proposal(
    current: &JobState,
    event: &JobAttemptEvent,
    reference_now_ns: i64,
    max_skew_ns: i64,
) -> WorkflowResult<ReduceOutcome> {
    validate_clock_skew(event, reference_now_ns, max_skew_ns)?;
    let (_, outcome) = reduce_job_event(current, event)?;
    Ok(outcome)
}

/// Deterministic C07-5 job reducer (`C07-5`, `D9-6`, `O26-1`, `P-ingest-2`, `R12-1`).
///
/// - Terminal attempts are immutable: conflicting terminal state or timestamp returns `Conflict`.
/// - Replaying an earlier event `(epoch, sequence)` or a late `Started` event for an already
///   terminal attempt is treated as an idempotent `Duplicate` (`O26-1`).
/// - Retries do not double-count runs; failed attempts are preserved even after recovery.
/// - Current health reflects only the latest run's status (or `Unknown` when no SDK data exists)
///   and is never conflated with historical failure counts.
pub fn reduce_job_event(
    current: &JobState,
    event: &JobAttemptEvent,
) -> WorkflowResult<(JobState, ReduceOutcome)> {
    validate_event_shape(event)?;
    if !current.job_id.is_empty() && current.job_id != event.job_id {
        return Err(WorkflowError::Invalid("job_id_mismatch"));
    }

    let existing_attempt = current.attempts.get(&event.attempt_id);
    let existing_run = current.runs.get(&event.run_id);

    if let Some(a) = existing_attempt {
        if a.run_id != event.run_id
            || a.ordinal != event.ordinal
            || a.observed_ns != event.observed_ns
        {
            return Err(WorkflowError::conflict("job_attempt_identity_conflict"));
        }
        if existing_run.is_none() {
            return Err(WorkflowError::Corrupt("job_attempt_missing_run"));
        }
    }
    if let Some(r) = existing_run
        && r.schedule_key != event.schedule_key
    {
        return Err(WorkflowError::conflict("job_run_schedule_conflict"));
    }

    let order_ts = event_order_ns(event);
    if existing_run.is_none()
        && current.compaction.evicted_runs > 0
        && order_ts <= current.compaction.through_ns
    {
        return Ok((current.clone(), ReduceOutcome::Ignored));
    }

    if let Some(a) = existing_attempt {
        // Exact (epoch, sequence) replay check.
        if let Some(applied) = a
            .events
            .iter()
            .find(|e| e.producer_epoch == event.producer_epoch && e.sequence == event.sequence)
        {
            if applied.state != event.state || applied.terminal_ns != event.terminal_ns {
                return Err(WorkflowError::conflict("job_event_sequence_conflict"));
            }
            merge_cause(a, event)?;
            return Ok((current.clone(), ReduceOutcome::Duplicate));
        }
        // O26-1: a replayed earlier non-terminal event for an already-terminal attempt is
        // treated as an idempotent duplicate (never reopens or rewrites the terminal attempt).
        if let Some(term) = a.terminal {
            if !event.state.is_terminal() {
                merge_cause(a, event)?;
                return Ok((current.clone(), ReduceOutcome::Duplicate));
            }
            let incoming = TerminalOutcome {
                state: event.state,
                at_ns: event.terminal_ns.unwrap_or(0),
            };
            if term != incoming {
                return Err(WorkflowError::conflict("job_terminal_attempt_immutable"));
            }
            merge_cause(a, event)?;
            return Ok((current.clone(), ReduceOutcome::Duplicate));
        }
    }

    let mut next = current.clone();
    if next.job_id.is_empty() {
        next.job_id = event.job_id.clone();
    }

    let mut attempt = existing_attempt.cloned().unwrap_or_else(|| Attempt {
        id: event.attempt_id.clone(),
        run_id: event.run_id.clone(),
        ordinal: event.ordinal,
        observed_ns: event.observed_ns,
        started: false,
        terminal: None,
        cause_trace: None,
        cause_error: None,
        events: Vec::new(),
    });

    let has_attempt = existing_attempt.is_some();
    let run_attempt_len = existing_run.map(|r| r.attempts.len()).unwrap_or(0);
    if attempt.events.len() >= MAX_EVENTS_PER_ATTEMPT
        || (!has_attempt && run_attempt_len >= MAX_ATTEMPTS_PER_RUN)
    {
        return Err(WorkflowError::Quota("job_attempt_bound_exceeded"));
    }

    let (ct, ce) = merge_cause(&attempt, event)?;
    attempt.cause_trace = ct;
    attempt.cause_error = ce;

    match event.state {
        AttemptState::Started => {
            attempt.started = true;
        }
        AttemptState::Succeeded | AttemptState::Failed | AttemptState::Cancelled => {
            let result = TerminalOutcome {
                state: event.state,
                at_ns: event
                    .terminal_ns
                    .ok_or(WorkflowError::Invalid("job_terminal_missing_time"))?,
            };
            if let Some(prev) = attempt.terminal
                && prev != result
            {
                return Err(WorkflowError::conflict("job_terminal_attempt_immutable"));
            }
            attempt.terminal = Some(result);
            if event.state == AttemptState::Failed {
                next.historical_failures += 1;
            }
        }
    }

    attempt.events.push(AppliedAttemptEvent {
        producer_epoch: event.producer_epoch.clone(),
        sequence: event.sequence,
        state: event.state,
        terminal_ns: event.terminal_ns,
    });
    attempt.events.sort_by(|a, b| {
        (a.producer_epoch.as_str(), a.sequence).cmp(&(b.producer_epoch.as_str(), b.sequence))
    });

    next.attempts.insert(attempt.id.clone(), attempt);

    let scheduled_at_ns = ScheduleKey::parse_wire(&event.schedule_key)
        .ok()
        .map(|k| k.utc_instant_ns);
    let run = next
        .runs
        .entry(event.run_id.clone())
        .or_insert_with(|| JobRun {
            id: event.run_id.clone(),
            schedule_key: event.schedule_key.clone(),
            scheduled_at_ns,
            started_ns: event.observed_ns,
            attempts: Vec::new(),
            final_attempt: event.attempt_id.clone(),
            status: RunStatus::Running,
            recovered: false,
            failed_attempt_count: 0,
        });
    if !run.attempts.iter().any(|id| id == &event.attempt_id) {
        run.attempts.push(event.attempt_id.clone());
    }

    refresh_run(&mut next, &event.run_id);
    evict_old_runs(&mut next);
    refresh_health(&mut next);

    Ok((next, ReduceOutcome::Applied))
}

fn validate_event_shape(e: &JobAttemptEvent) -> WorkflowResult<()> {
    if e.job_id.is_empty()
        || e.run_id.is_empty()
        || e.attempt_id.is_empty()
        || e.producer_epoch.is_empty()
        || e.ordinal == 0
        || e.observed_ns <= 0
        || e.schedule_key.is_empty()
        || e.schedule_key.len() > 256
    {
        return Err(WorkflowError::Invalid("job_event_invalid"));
    }
    match e.state {
        AttemptState::Started => {
            if e.terminal_ns.is_some() {
                return Err(WorkflowError::Invalid("job_started_with_terminal_time"));
            }
        }
        AttemptState::Succeeded | AttemptState::Failed | AttemptState::Cancelled => {
            let Some(t) = e.terminal_ns else {
                return Err(WorkflowError::Invalid("job_terminal_missing_time"));
            };
            if t < e.observed_ns {
                return Err(WorkflowError::Invalid("job_terminal_before_observed"));
            }
        }
    }
    Ok(())
}

fn merge_cause(
    attempt: &Attempt,
    event: &JobAttemptEvent,
) -> WorkflowResult<(Option<String>, Option<String>)> {
    let ct = match (&attempt.cause_trace, &event.cause_trace) {
        (Some(a), Some(b)) if a != b => {
            return Err(WorkflowError::conflict("job_cause_trace_conflict"));
        }
        (Some(a), _) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };
    let ce = match (&attempt.cause_error, &event.cause_error) {
        (Some(a), Some(b)) if a != b => {
            return Err(WorkflowError::conflict("job_cause_error_conflict"));
        }
        (Some(a), _) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };
    Ok((ct, ce))
}

fn event_order_ns(e: &JobAttemptEvent) -> i64 {
    ScheduleKey::parse_wire(&e.schedule_key)
        .map(|k| k.utc_instant_ns)
        .unwrap_or(e.observed_ns)
}

fn refresh_run(state: &mut JobState, run_id: &str) {
    let Some(mut run) = state.runs.get(run_id).cloned() else {
        return;
    };
    run.attempts.sort_by(|a, b| {
        let xa = &state.attempts[a];
        let xb = &state.attempts[b];
        (xa.ordinal, xa.observed_ns, xa.id.as_str()).cmp(&(
            xb.ordinal,
            xb.observed_ns,
            xb.id.as_str(),
        ))
    });
    if let Some(last) = run.attempts.last() {
        run.final_attempt = last.clone();
    }
    run.started_ns = run
        .attempts
        .iter()
        .map(|id| state.attempts[id].observed_ns)
        .min()
        .unwrap_or(run.started_ns);

    let failed_count = run
        .attempts
        .iter()
        .filter(|id| state.attempts[*id].effective_state() == AttemptState::Failed)
        .count();
    run.failed_attempt_count = failed_count;

    let final_state = state.attempts[&run.final_attempt].effective_state();
    run.status = match final_state {
        AttemptState::Started => RunStatus::Running,
        AttemptState::Succeeded => {
            if failed_count > 0 {
                RunStatus::Recovered
            } else {
                RunStatus::Succeeded
            }
        }
        AttemptState::Failed => RunStatus::Failed,
        AttemptState::Cancelled => RunStatus::Cancelled,
    };
    run.recovered = run.status == RunStatus::Recovered;
    state.runs.insert(run_id.to_owned(), run);
}

fn evict_old_runs(state: &mut JobState) {
    while state.runs.len() > MAX_RETAINED_RUNS
        || (state.attempts.len() > MAX_RETAINED_ATTEMPTS && state.runs.len() > 1)
    {
        let Some(oldest_id) = state
            .runs
            .values()
            .min_by_key(|r| (r.scheduled_at_ns.unwrap_or(r.started_ns), r.id.as_str()))
            .map(|r| r.id.clone())
        else {
            break;
        };
        if let Some(removed) = state.runs.remove(&oldest_id) {
            let ts = removed.scheduled_at_ns.unwrap_or(removed.started_ns);
            state.compaction.evicted_runs += 1;
            state.compaction.through_ns = state.compaction.through_ns.max(ts);
            for aid in removed.attempts {
                state.attempts.remove(&aid);
            }
        }
    }
}

fn refresh_health(state: &mut JobState) {
    let Some(latest) = state
        .runs
        .values()
        .max_by_key(|r| (r.scheduled_at_ns.unwrap_or(r.started_ns), r.id.as_str()))
    else {
        state.current_health = JobHealth::Unknown;
        return;
    };
    state.current_health = match latest.status {
        RunStatus::Succeeded | RunStatus::Recovered => JobHealth::Healthy,
        RunStatus::Running => JobHealth::Running,
        RunStatus::Failed => JobHealth::Failing,
        RunStatus::Cancelled => JobHealth::Cancelled,
    };
}

/// Per-record job book (`O84-2`, `O85-2`) storing each job independently keyed by
/// `(org_id, project_id, job_id)`.
#[derive(Clone, Debug, Default)]
pub struct JobBook {
    records: BTreeMap<(String, String, String), Vec<u8>>,
}

impl JobBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(
        &mut self,
        org_id: &str,
        project_id: &str,
        state: &JobState,
    ) -> WorkflowResult<usize> {
        let encoded =
            serde_json::to_vec(state).map_err(|_| WorkflowError::Corrupt("job_encode_failed"))?;
        let bytes = encoded.len();
        self.records.insert(
            (
                org_id.to_owned(),
                project_id.to_owned(),
                state.job_id.clone(),
            ),
            encoded,
        );
        Ok(bytes)
    }

    pub fn get(
        &self,
        org_id: &str,
        project_id: &str,
        job_id: &str,
    ) -> WorkflowResult<Option<JobState>> {
        let Some(raw) =
            self.records
                .get(&(org_id.to_owned(), project_id.to_owned(), job_id.to_owned()))
        else {
            return Ok(None);
        };
        let state =
            serde_json::from_slice(raw).map_err(|_| WorkflowError::Corrupt("job_decode_failed"))?;
        Ok(Some(state))
    }

    pub fn list_project(&self, org_id: &str, project_id: &str) -> WorkflowResult<Vec<JobState>> {
        let mut out = Vec::new();
        for ((o, p, _), raw) in &self.records {
            if o == org_id && p == project_id {
                let st: JobState = serde_json::from_slice(raw)
                    .map_err(|_| WorkflowError::Corrupt("job_decode_failed"))?;
                out.push(st);
            }
        }
        Ok(out)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
