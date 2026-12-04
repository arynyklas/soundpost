// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Ingest freshness, distinct cursors, producer counters, and unsupported-capability tracking (`D6-13`).
//!
//! Guarantees:
//! - Committed (Raft quorum), applied (metadata/view cut), and indexed (sealed/indexed cut) cursors
//!   are tracked and reported distinctly (`indexed <= applied <= committed`).
//! - Producer capture and drop counters are tracked distinctly per `(org, project, source, producer)`.
//! - Unsupported-capability records (from `Signal::Capability` records) are stored distinctly.
//! - Absence of error/telemetry records WITHOUT both a healthy producer and fresh cursors yields
//!   [`SignalHealthStatus::Unknown`], NEVER zero errors (`D6-13`).

use core::time::Duration;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sp_model::{Id, Payload, Record, RouteSlot, Signal};

/// Distinct durability & visibility cursors for one route slot (`D6-13`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotCursors {
    pub slot: u16,
    /// Raft quorum-committed log index.
    pub committed: u64,
    /// Durably applied metadata & published `View` cut.
    pub applied: u64,
    /// Indexed / sealed cut ready for indexed queries.
    pub indexed: u64,
}

impl SlotCursors {
    pub fn new(slot: RouteSlot, committed: u64, applied: u64, indexed: u64) -> Self {
        let applied = applied.min(committed);
        let indexed = indexed.min(applied);
        Self {
            slot: slot.get(),
            committed,
            applied,
            indexed,
        }
    }

    pub fn apply_lag(&self) -> u64 {
        self.committed.saturating_sub(self.applied)
    }

    pub fn index_lag(&self) -> u64 {
        self.applied.saturating_sub(self.indexed)
    }
}

/// Per-producer capture and drop counters (`D6-13`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerStats {
    pub org: String,
    pub project: String,
    pub source: String,
    pub producer: String,
    pub captured_records: u64,
    pub dropped_records: u64,
    pub last_seen_ns: u64,
    pub last_drop_ns: Option<u64>,
}

impl ProducerStats {
    /// A producer is healthy at `now_ns` iff it has captured at least one record recently (within
    /// `max_age`) and has no drops recorded within the freshness window.
    pub fn is_healthy(&self, now_ns: u64, max_age: Duration) -> bool {
        if self.last_seen_ns == 0 || self.captured_records == 0 {
            return false;
        }
        let max_age_ns = u64::try_from(max_age.as_nanos()).unwrap_or(u64::MAX);
        let age = now_ns.saturating_sub(self.last_seen_ns);
        if age > max_age_ns {
            return false;
        }
        if let Some(drop_ts) = self.last_drop_ns
            && now_ns.saturating_sub(drop_ts) <= max_age_ns
        {
            return false;
        }
        true
    }
}

/// Distinct record of a producer reporting an unsupported capture capability (`D6-13`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedCapabilityRecord {
    pub org: String,
    pub project: String,
    pub source: String,
    pub producer: String,
    pub capability: String,
    pub reason: String,
    pub observed_at_ns: u64,
}

/// Closed reason codes explaining why signal absence evaluates to `unknown` rather than zero errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessUnknownReason {
    NoHealthyProducer,
    StaleAppliedCursor,
    StaleIndexedCursor,
    ProducerDropsObserved,
    UnsupportedCapability,
}

/// Freshness-aware evaluation of an error/signal count (`D6-13`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SignalHealthStatus {
    /// Proven zero errors: at least one healthy producer, fresh committed/applied/indexed cursors,
    /// no active drops, and no unsupported capability for the evaluated signal.
    ZeroErrors,
    /// Actual errors observed (even if freshness caveats also exist).
    ErrorsObserved {
        count: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caveats: Vec<FreshnessUnknownReason>,
    },
    /// Absence of records CANNOT be reported as zero errors because producer health, cursors,
    /// drops, or unsupported capability prevent proving zero errors (`D6-13`).
    Unknown {
        reasons: Vec<FreshnessUnknownReason>,
    },
}

/// Freshness thresholds used when evaluating whether absence of records is `ZeroErrors` or `Unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshnessPolicy {
    pub max_producer_age: Duration,
    pub max_apply_lag: u64,
    pub max_index_lag: u64,
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self {
            max_producer_age: Duration::from_secs(60),
            max_apply_lag: 0,
            max_index_lag: 0,
        }
    }
}

/// Point-in-time freshness snapshot for a `(org, project)` scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessReport {
    pub cursors: Vec<SlotCursors>,
    pub producers: Vec<ProducerStats>,
    pub unsupported_capabilities: Vec<UnsupportedCapabilityRecord>,
    pub health: SignalHealthStatus,
}

/// Runtime tracker aggregating committed/applied/indexed cursors, producer capture & drop
/// counters, and unsupported-capability records (`D6-13`).
#[derive(Clone, Debug, Default)]
pub struct FreshnessTracker {
    cursors: BTreeMap<u16, SlotCursors>,
    producers: BTreeMap<(Id, Id, Id, Id), ProducerStats>,
    unsupported_capabilities: Vec<UnsupportedCapabilityRecord>,
    observed_errors: BTreeMap<(Id, Id), u64>,
}

const MAX_UNSUPPORTED_CAPABILITY_RECORDS: usize = 4096;

impl FreshnessTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates the distinct `(committed, applied, indexed)` cursors for `slot`.
    pub fn update_cursors(&mut self, slot: RouteSlot, committed: u64, applied: u64, indexed: u64) {
        self.cursors.insert(
            slot.get(),
            SlotCursors::new(slot, committed, applied, indexed),
        );
    }

    /// Returns the distinct cursors for `slot`, if tracked.
    pub fn slot_cursors(&self, slot: RouteSlot) -> Option<SlotCursors> {
        self.cursors.get(&slot.get()).copied()
    }

    /// Returns all recorded unsupported-capability observations.
    pub fn unsupported_capabilities(&self) -> &[UnsupportedCapabilityRecord] {
        &self.unsupported_capabilities
    }

    /// Explicitly records an unsupported capability observation for `(org, project, source, producer)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_unsupported_capability(
        &mut self,
        org: Id,
        project: Id,
        source: Id,
        producer: Id,
        capability: impl Into<String>,
        reason: impl Into<String>,
        observed_at_ns: u64,
    ) {
        if self.unsupported_capabilities.len() >= MAX_UNSUPPORTED_CAPABILITY_RECORDS {
            self.unsupported_capabilities.remove(0);
        }
        self.unsupported_capabilities
            .push(UnsupportedCapabilityRecord {
                org: org.to_string(),
                project: project.to_string(),
                source: source.to_string(),
                producer: producer.to_string(),
                capability: capability.into(),
                reason: reason.into(),
                observed_at_ns,
            });
    }

    /// Records an admitted batch's records into producer capture/drop counters, error counts, and
    /// unsupported-capability records.
    pub fn record_admitted_batch(
        &mut self,
        org: Id,
        project: Id,
        source: Id,
        producer: Id,
        records: &[Record],
        now_ns: u64,
    ) {
        let key = (org, project, source, producer);
        let stats = self.producers.entry(key).or_insert_with(|| ProducerStats {
            org: org.to_string(),
            project: project.to_string(),
            source: source.to_string(),
            producer: producer.to_string(),
            captured_records: 0,
            dropped_records: 0,
            last_seen_ns: 0,
            last_drop_ns: None,
        });
        stats.last_seen_ns = stats.last_seen_ns.max(now_ns);

        let mut cap_records: Vec<(String, String)> = Vec::new();
        for rec in records {
            match rec.kind {
                Signal::Loss => {
                    let dropped = parse_loss_count(&rec.payload).unwrap_or(1);
                    stats.dropped_records = stats.dropped_records.saturating_add(dropped);
                    if dropped > 0 {
                        stats.last_drop_ns =
                            Some(stats.last_drop_ns.map_or(now_ns, |prev| prev.max(now_ns)));
                    }
                }
                Signal::Capability => {
                    stats.captured_records = stats.captured_records.saturating_add(1);
                    if let Some((cap, reason)) = parse_unsupported_capability(&rec.payload) {
                        cap_records.push((cap, reason));
                    }
                }
                Signal::Error => {
                    stats.captured_records = stats.captured_records.saturating_add(1);
                    let entry = self.observed_errors.entry((org, project)).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                _ => {
                    stats.captured_records = stats.captured_records.saturating_add(1);
                }
            }
        }
        for (cap, reason) in cap_records {
            self.record_unsupported_capability(org, project, source, producer, cap, reason, now_ns);
        }
    }

    /// Explicitly records a producer-reported or admission-level drop count for `(org, project, source, producer)`.
    pub fn record_producer_drop(
        &mut self,
        org: Id,
        project: Id,
        source: Id,
        producer: Id,
        dropped_count: u64,
        now_ns: u64,
    ) {
        if dropped_count == 0 {
            return;
        }
        let key = (org, project, source, producer);
        let stats = self.producers.entry(key).or_insert_with(|| ProducerStats {
            org: org.to_string(),
            project: project.to_string(),
            source: source.to_string(),
            producer: producer.to_string(),
            captured_records: 0,
            dropped_records: 0,
            last_seen_ns: 0,
            last_drop_ns: None,
        });
        stats.dropped_records = stats.dropped_records.saturating_add(dropped_count);
        stats.last_drop_ns = Some(stats.last_drop_ns.map_or(now_ns, |prev| prev.max(now_ns)));
    }

    /// Evaluates whether `(org, project)` for `signal` can truthfully report `ZeroErrors`,
    /// `ErrorsObserved`, or must report `Unknown` (`D6-13`).
    pub fn evaluate_health(
        &self,
        org: Id,
        project: Id,
        signal: Signal,
        min_required_cursor: u64,
        now_ns: u64,
        policy: FreshnessPolicy,
    ) -> FreshnessReport {
        let org_s = org.to_string();
        let proj_s = project.to_string();

        let producers: Vec<ProducerStats> = self
            .producers
            .iter()
            .filter(|((o, p, _, _), _)| *o == org && *p == project)
            .map(|(_, s)| s.clone())
            .collect();

        let unsupported_capabilities: Vec<UnsupportedCapabilityRecord> = self
            .unsupported_capabilities
            .iter()
            .filter(|r| r.org == org_s && r.project == proj_s)
            .cloned()
            .collect();

        let cursors: Vec<SlotCursors> = self.cursors.values().copied().collect();

        let mut reasons = Vec::new();

        // 1. Producer health & drops check.
        let has_healthy_producer = producers
            .iter()
            .any(|p| p.is_healthy(now_ns, policy.max_producer_age));
        if !has_healthy_producer {
            reasons.push(FreshnessUnknownReason::NoHealthyProducer);
        }
        let max_age_ns = u64::try_from(policy.max_producer_age.as_nanos()).unwrap_or(u64::MAX);
        if producers.iter().any(|p| {
            p.dropped_records > 0
                && p.last_drop_ns
                    .is_some_and(|ts| now_ns.saturating_sub(ts) <= max_age_ns)
        }) {
            reasons.push(FreshnessUnknownReason::ProducerDropsObserved);
        }

        // 2. Cursor freshness check (committed vs applied vs indexed).
        if cursors.is_empty()
            || cursors
                .iter()
                .any(|c| c.applied < min_required_cursor || c.apply_lag() > policy.max_apply_lag)
        {
            reasons.push(FreshnessUnknownReason::StaleAppliedCursor);
        }
        if cursors.is_empty()
            || cursors
                .iter()
                .any(|c| c.indexed < min_required_cursor || c.index_lag() > policy.max_index_lag)
        {
            reasons.push(FreshnessUnknownReason::StaleIndexedCursor);
        }

        // 3. Unsupported capability check for the requested signal.
        let sig_name = signal_name(signal);
        if unsupported_capabilities.iter().any(|c| {
            c.capability.eq_ignore_ascii_case(sig_name)
                || c.capability.eq_ignore_ascii_case("all")
                || (signal == Signal::Error && c.capability.eq_ignore_ascii_case("errors"))
        }) {
            reasons.push(FreshnessUnknownReason::UnsupportedCapability);
        }

        reasons.sort();
        reasons.dedup();

        let err_count = self
            .observed_errors
            .get(&(org, project))
            .copied()
            .unwrap_or(0);
        let health = if signal == Signal::Error && err_count > 0 {
            SignalHealthStatus::ErrorsObserved {
                count: err_count,
                caveats: reasons,
            }
        } else if reasons.is_empty() {
            SignalHealthStatus::ZeroErrors
        } else {
            SignalHealthStatus::Unknown { reasons }
        };

        FreshnessReport {
            cursors,
            producers,
            unsupported_capabilities,
            health,
        }
    }
}

fn signal_name(signal: Signal) -> &'static str {
    match signal {
        Signal::Metric => "metric",
        Signal::Log => "log",
        Signal::Span => "span",
        Signal::Error => "error",
        Signal::JobAttempt => "job_attempt",
        Signal::ReplayChunk => "replay_chunk",
        Signal::ProfileChunk => "profile_chunk",
        Signal::Capability => "capability",
        Signal::Loss => "loss",
        Signal::Condition => "condition",
    }
}

fn parse_loss_count(payload: &Payload) -> Option<u64> {
    let Payload::Body(bytes) = payload else {
        return None;
    };
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    let raw = obj.get("count").or_else(|| obj.get("dropped_count"))?;
    match raw {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => sp_model::parse_canonical_u64(s).ok(),
        _ => None,
    }
}

fn parse_unsupported_capability(payload: &Payload) -> Option<(String, String)> {
    let Payload::Body(bytes) = payload else {
        return None;
    };
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    let status = obj.get("status").and_then(serde_json::Value::as_str)?;
    if status.eq_ignore_ascii_case("supported") || status.eq_ignore_ascii_case("enabled") {
        return None;
    }
    let cap = obj
        .get("signal")
        .or_else(|| obj.get("capability"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let reason = obj
        .get("reason_code")
        .or_else(|| obj.get("reason"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unsupported")
        .to_owned();
    Some((cap, reason))
}
