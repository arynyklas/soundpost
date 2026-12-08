// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure sans-IO conditions reducer with severity mapping (`critical->Critical`,
//! `error->Major`, `warning/info->Minor`), monotonic `(epoch, sequence)` ordering,
//! and explicit `Unknown` freshness without implicit recovery (`C07-6`, `D8-8`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_model::{Cause, Fault, Id, InvalidReason, Label};

use crate::types::{ConditionIntent, RuleHealth, derive_id, valid_severity};

pub const MAX_RECENT_EVENTS: usize = 64;
const MAX_LABELS: usize = 64;
const MAX_LINKS: usize = 32;
const MAX_LABEL_NAME: usize = 256;
const MAX_LABEL_VAL: usize = 1024;

/// Incident/condition severity class mapped from alert severity (`Task 4.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ConditionSeverityClass {
    Minor,
    Major,
    Critical,
}

/// Maps closed rule severity strings to `ConditionSeverityClass`:
/// `critical -> Critical`, `error -> Major`, `warning | info -> Minor`.
pub fn map_severity_class(severity: &str) -> Option<ConditionSeverityClass> {
    match severity {
        "critical" => Some(ConditionSeverityClass::Critical),
        "error" => Some(ConditionSeverityClass::Major),
        "warning" | "info" => Some(ConditionSeverityClass::Minor),
        _ => None,
    }
}

/// Canonical condition phase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionPhase {
    #[default]
    None,
    Pending,
    Firing,
    Recovering,
    Recovered,
}

impl ConditionPhase {
    fn from_status(status: &str) -> Option<Self> {
        match status {
            "pending" => Some(Self::Pending),
            "firing" => Some(Self::Firing),
            "recovering" => Some(Self::Recovering),
            "recovered" | "resolved" => Some(Self::Recovered),
            _ => None,
        }
    }
}

/// Condition freshness status (`unknown` never implies recovery).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionFreshness {
    #[default]
    Fresh,
    Stale,
    Unknown,
}

/// Input event fed to [`reduce_condition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionEventInput {
    pub condition_id: Id,
    pub epoch: Id,
    pub sequence: u64,
    pub at_ns: i64,
    pub status: String,
    pub severity: String,
    pub labels: Vec<Label>,
    pub links: Vec<Id>,
}

impl From<&ConditionIntent> for ConditionEventInput {
    fn from(intent: &ConditionIntent) -> Self {
        Self {
            condition_id: intent.condition_id,
            epoch: intent.epoch,
            sequence: intent.sequence,
            at_ns: intent.at_ns,
            status: intent.status.clone(),
            severity: intent.severity.clone(),
            labels: intent.labels.clone(),
            links: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRef {
    pub epoch: Id,
    pub sequence: u64,
    pub at_ns: i64,
    pub status: String,
    pub digest: [u8; 32],
}

/// Reduced state of one condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionState {
    pub condition_id: Id,
    pub version: u64,
    pub phase: ConditionPhase,
    pub freshness: ConditionFreshness,
    pub freshness_reason: String,
    pub fresh_at_ns: i64,
    pub epoch: Option<Id>,
    pub sequence: u64,
    pub event_at_ns: i64,
    pub severity: String,
    pub severity_class: Option<ConditionSeverityClass>,
    pub labels: Vec<Label>,
    pub links: Vec<Id>,
    pub episode: Option<Id>,
    pub notify: bool,
    pub recent: Vec<EventRef>,
}

impl ConditionState {
    pub fn empty(condition_id: Id) -> Self {
        Self {
            condition_id,
            version: 0,
            phase: ConditionPhase::None,
            freshness: ConditionFreshness::Fresh,
            freshness_reason: String::new(),
            fresh_at_ns: 0,
            epoch: None,
            sequence: 0,
            event_at_ns: 0,
            severity: String::new(),
            severity_class: None,
            labels: Vec::new(),
            links: Vec::new(),
            episode: None,
            notify: false,
            recent: Vec::new(),
        }
    }
}

fn canonical_status(s: &str) -> Option<&'static str> {
    match s {
        "pending" => Some("pending"),
        "firing" => Some("firing"),
        "recovering" => Some("recovering"),
        "recovered" | "resolved" => Some("recovered"),
        "unknown" => Some("unknown"),
        _ => None,
    }
}

/// Tie-break rank for timestamp-only events: never prefers recovery over firing.
fn status_rank(status: &str) -> u8 {
    match status {
        "recovered" => 0,
        "pending" => 1,
        "recovering" => 2,
        "firing" => 3,
        _ => 4, // unknown: most cautious
    }
}

fn event_digest(ev: &ConditionEventInput, canonical: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sp-rules/cond-event/v1");
    h.update(ev.condition_id.as_bytes());
    h.update(ev.epoch.as_bytes());
    h.update(ev.sequence.to_be_bytes());
    h.update(ev.at_ns.to_be_bytes());
    h.update((canonical.len() as u32).to_be_bytes());
    h.update(canonical.as_bytes());
    h.update((ev.severity.len() as u32).to_be_bytes());
    h.update(ev.severity.as_bytes());
    h.update((ev.labels.len() as u32).to_be_bytes());
    for l in &ev.labels {
        h.update((l.name.len() as u32).to_be_bytes());
        h.update(l.name.as_bytes());
        h.update((l.value.len() as u32).to_be_bytes());
        h.update(l.value.as_bytes());
    }
    h.update((ev.links.len() as u32).to_be_bytes());
    for id in &ev.links {
        h.update(id.as_bytes());
    }
    h.finalize().into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventOrder {
    Newer,
    Stale,
    Duplicate,
    Conflict,
}

fn classify_order(cur: &ConditionState, r: &EventRef) -> EventOrder {
    let Some(last) = cur.recent.last() else {
        return EventOrder::Newer;
    };
    if r.sequence > 0 {
        for seen in &cur.recent {
            if seen.epoch == r.epoch && seen.sequence == r.sequence {
                return if seen.digest == r.digest {
                    EventOrder::Duplicate
                } else {
                    EventOrder::Conflict
                };
            }
        }
    }
    if r.sequence > 0 && last.sequence == 0 {
        return EventOrder::Newer;
    }
    if r.sequence == 0 && last.sequence > 0 {
        return EventOrder::Stale;
    }
    if r.sequence > 0 && r.epoch == last.epoch {
        return if r.sequence > last.sequence {
            EventOrder::Newer
        } else {
            EventOrder::Stale
        };
    }
    if r.sequence > 0 {
        if r.at_ns != last.at_ns {
            return if r.at_ns > last.at_ns {
                EventOrder::Newer
            } else {
                EventOrder::Stale
            };
        }
        return if r.epoch.as_bytes() > last.epoch.as_bytes() {
            EventOrder::Newer
        } else {
            EventOrder::Stale
        };
    }
    if r.at_ns != last.at_ns {
        return if r.at_ns > last.at_ns {
            EventOrder::Newer
        } else {
            EventOrder::Stale
        };
    }
    let a = status_rank(&r.status);
    let b = status_rank(&last.status);
    if a != b {
        return if a > b {
            EventOrder::Newer
        } else {
            EventOrder::Stale
        };
    }
    if r.digest > last.digest {
        EventOrder::Newer
    } else {
        EventOrder::Stale
    }
}

/// Pure sans-IO condition reducer folding one event into `ConditionState`.
///
/// - Rejects invalid severities/statuses/unsorted labels.
/// - Maps severity to [`ConditionSeverityClass`] (`critical->Critical`, `error->Major`, `warning/info->Minor`).
/// - Duplicate/stale events return `current` unchanged (same `version`).
/// - Conflicting `(epoch, sequence)` payload returns `Conflict`.
/// - `unknown` status never moves the phase; it marks `ConditionFreshness::Unknown`.
pub fn reduce_condition(
    current: &ConditionState,
    event: &ConditionEventInput,
) -> Result<ConditionState, Fault> {
    let invalid = || Fault::from(Cause::Invalid(InvalidReason::Batch));
    let Some(status) = canonical_status(&event.status) else {
        return Err(invalid());
    };
    if event.at_ns < 0
        || !valid_severity(&event.severity)
        || event.labels.len() > MAX_LABELS
        || event.links.len() > MAX_LINKS
    {
        return Err(invalid());
    }
    for l in &event.labels {
        if l.name.is_empty() || l.name.len() > MAX_LABEL_NAME || l.value.len() > MAX_LABEL_VAL {
            return Err(invalid());
        }
    }
    for w in event.labels.windows(2) {
        if w[0].name >= w[1].name {
            return Err(invalid());
        }
    }

    let digest = event_digest(event, status);
    let ev_ref = EventRef {
        epoch: event.epoch,
        sequence: event.sequence,
        at_ns: event.at_ns,
        status: status.to_owned(),
        digest,
    };

    if current.version > 0 {
        if current.condition_id != event.condition_id {
            return Err(invalid());
        }
        if current.recent.is_empty() {
            return Err(Fault::from(Cause::Corrupt));
        }
        match classify_order(current, &ev_ref) {
            EventOrder::Stale | EventOrder::Duplicate => return Ok(current.clone()),
            EventOrder::Conflict => return Err(Fault::from(Cause::Conflict)),
            EventOrder::Newer => {}
        }
    }

    let mut next = current.clone();
    let prev_phase = next.phase;
    next.condition_id = event.condition_id;
    next.version = next.version.saturating_add(1);
    next.epoch = Some(event.epoch);
    next.sequence = event.sequence;
    next.event_at_ns = event.at_ns;
    next.severity = event.severity.clone();
    next.severity_class = map_severity_class(&event.severity);
    next.labels = event.labels.clone();
    next.links = event.links.clone();
    next.notify = true;

    let initialized = current.version > 0;
    if status == "unknown" {
        merge_freshness(
            &mut next,
            initialized,
            event.at_ns,
            ConditionFreshness::Unknown,
            "source_unknown",
        );
    } else {
        if let Some(p) = ConditionPhase::from_status(status) {
            next.phase = p;
        }
        merge_freshness(
            &mut next,
            initialized,
            event.at_ns,
            ConditionFreshness::Fresh,
            "",
        );
    }

    if matches!(
        next.phase,
        ConditionPhase::Pending | ConditionPhase::Firing | ConditionPhase::Recovering
    ) && matches!(prev_phase, ConditionPhase::None | ConditionPhase::Recovered)
    {
        let seq_b = event.sequence.to_be_bytes();
        let at_b = event.at_ns.to_be_bytes();
        next.episode = Some(derive_id(
            "episode",
            &[
                event.condition_id.as_bytes(),
                event.epoch.as_bytes(),
                &seq_b,
                &at_b,
            ],
        ));
    }

    next.recent.push(ev_ref);
    if next.recent.len() > MAX_RECENT_EVENTS {
        let drop_n = next.recent.len() - MAX_RECENT_EVENTS;
        next.recent.drain(..drop_n);
    }
    Ok(next)
}

/// Input health observation folded into a condition (`D7.2-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionObservation {
    pub at_ns: i64,
    pub health: RuleHealth,
    pub reason: String,
}

fn freshness_rank(f: ConditionFreshness) -> u8 {
    match f {
        ConditionFreshness::Fresh => 0,
        ConditionFreshness::Stale => 1,
        ConditionFreshness::Unknown => 2,
    }
}

fn merge_freshness(
    s: &mut ConditionState,
    initialized: bool,
    at_ns: i64,
    f: ConditionFreshness,
    reason: &str,
) -> bool {
    if initialized {
        if f == ConditionFreshness::Fresh {
            if s.freshness == ConditionFreshness::Fresh || at_ns <= s.fresh_at_ns {
                return false;
            }
        } else {
            let newer = if at_ns != s.fresh_at_ns {
                at_ns > s.fresh_at_ns
            } else {
                let a = freshness_rank(f);
                let b = freshness_rank(s.freshness);
                a > b || (a == b && reason > s.freshness_reason.as_str())
            };
            if !newer {
                return false;
            }
        }
    }
    s.freshness = f;
    s.freshness_reason = reason.to_owned();
    s.fresh_at_ns = at_ns;
    true
}

/// Folds the input health of one rule evaluation into a condition (`D7.2-12`).
/// Never changes phase and never produces a recovery: `Unknown`/`Error` marks explicit freshness.
pub fn observe_condition(
    current: &ConditionState,
    obs: &ConditionObservation,
) -> Result<ConditionState, Fault> {
    let invalid = || Fault::from(Cause::Invalid(InvalidReason::Batch));
    if obs.at_ns < 0 || current.version == 0 {
        return Err(invalid());
    }
    let (freshness, reason) = match obs.health {
        RuleHealth::Ok => {
            if !obs.reason.is_empty() {
                return Err(invalid());
            }
            (ConditionFreshness::Fresh, "")
        }
        RuleHealth::Unknown | RuleHealth::Error => {
            let r = if obs.reason.is_empty() {
                "unspecified"
            } else {
                obs.reason.as_str()
            };
            let f = if r == "producer_stale" {
                ConditionFreshness::Stale
            } else {
                ConditionFreshness::Unknown
            };
            (f, r)
        }
    };
    let mut next = current.clone();
    if !merge_freshness(&mut next, true, obs.at_ns, freshness, reason) {
        return Ok(current.clone());
    }
    next.version = next.version.saturating_add(1);
    Ok(next)
}

/// Folds a rule-produced event and the rule health observation as one atomic transition (`D7.2-12`).
/// Refuses any recovery (`recovering` / `recovered` / `resolved`) claiming to come from a
/// non-`Ok` evaluation as a second line of defense against missing-data recovery.
pub fn join_condition(
    current: &ConditionState,
    event: &ConditionEventInput,
    obs: &ConditionObservation,
) -> Result<ConditionState, Fault> {
    if let Some(status) = canonical_status(&event.status)
        && obs.health != RuleHealth::Ok
        && matches!(status, "recovering" | "recovered")
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let reduced = reduce_condition(current, event)?;
    let mut observed = observe_condition(&reduced, obs)?;
    if reduced.version != current.version && observed.version != reduced.version {
        observed.version = reduced.version;
    }
    Ok(observed)
}
