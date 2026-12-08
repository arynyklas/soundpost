// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Core domain types, validation, deterministic ID derivation, and rule definitions
//! (`C07-6`, `D7.2-12`, `D8-8`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_model::{
    Cause, Cursor, Fault, Id, InvalidReason, Label, NativeHistogram, Signal, WireResource,
};
use sp_query::ops::Language;
use sp_query::profile::Registry;
use sp_query::scheduler::RequestBudget;

pub const MIN_INTERVAL_NS: i64 = 1_000_000_000; // 1s
pub const MAX_INTERVAL_NS: i64 = 24 * 3_600 * 1_000_000_000; // 24h
pub const MAX_HOLD_NS: i64 = 30 * 24 * 3_600 * 1_000_000_000; // 30d
pub const MAX_EXPRESSION_BYTES: usize = 64 << 10;
pub const MAX_LABEL_VALUE_BYTES: usize = 1024;
pub const MAX_RULE_LABELS: usize = 64;

/// What a rule produces from its instant vector evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Alert,
    Recording,
}

/// Missing-data policy when input is incomplete (`D7.2-12`).
/// Both policies block every recovery transition; they differ only in reported health.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingData {
    #[default]
    Unknown,
    Error,
}

/// Evaluation mode (live, backfill, or replay).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalMode {
    Live,
    Backfill,
    Replay,
}

/// Complete vs explicit unknown/error evaluation outcome (`D7.2-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalOutcome {
    Complete,
    Unknown,
    Error,
}

/// Alert lifecycle state machine including explicit `Unknown` and `Error` (`C07-6`, `D8-8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertPhase {
    #[default]
    Inactive,
    Pending,
    Firing,
    Recovering,
    Unknown,
    Error,
}

impl AlertPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Pending => "pending",
            Self::Firing => "firing",
            Self::Recovering => "recovering",
            Self::Unknown => "unknown",
            Self::Error => "error",
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::Inactive => 0,
            Self::Pending => 1,
            Self::Firing => 2,
            Self::Recovering => 3,
            Self::Unknown => 4,
            Self::Error => 5,
        }
    }
}

/// Health of the rule after its latest committed evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleHealth {
    #[default]
    Ok,
    Unknown,
    Error,
}

/// Fenced leadership token required to evaluate and commit `(rule, version, at)` (`C07-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FenceToken {
    pub group: Id,
    pub term: u64,
    pub leader_id: Id,
}

/// Registered recording producer identity for recording-rule batch emission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingProducer {
    pub source: Id,
    pub producer: Id,
    pub policy_revision: u64,
    pub resource: WireResource,
}

/// Immutable, version-pinned rule definition (`C07-6`, `D7.2-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: Id,
    pub project: Id,
    pub version: u64,
    pub kind: RuleKind,
    pub profile: String,
    pub feature_set: String,
    pub expression: String,
    pub interval_ns: i64,
    /// How long a series must remain continuously present before firing (`for`).
    pub for_ns: i64,
    /// How long a firing series must remain continuously absent before recovering (`keep_firing_for`).
    pub keep_firing_for_ns: i64,
    pub missing_data: MissingData,
    /// Closed alert severity vocabulary: `info`, `warning`, `error`, `critical`.
    pub severity: String,
    /// Recording rule destination metric name.
    pub record_name: String,
    /// Recording rule override labels (sorted, unique, never `__name__`).
    pub labels: Vec<Label>,
    pub budget: RequestBudget,
}

/// Closed alert severity check matching `conditions` admission rules.
pub fn valid_severity(s: &str) -> bool {
    matches!(s, "info" | "warning" | "error" | "critical")
}

fn is_valid_metric_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, &b)| {
        b.is_ascii_alphabetic() || b == b'_' || b == b':' || (i > 0 && b.is_ascii_digit())
    })
}

fn is_valid_label_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    bytes
        .iter()
        .enumerate()
        .all(|(i, &b)| b.is_ascii_alphabetic() || b == b'_' || (i > 0 && b.is_ascii_digit()))
}

impl Rule {
    pub fn language(&self) -> Option<Language> {
        if self.profile.starts_with("promql-") {
            Some(Language::PromQL)
        } else if self.profile.starts_with("logql-") {
            Some(Language::LogQL)
        } else {
            None
        }
    }

    pub fn signal(&self) -> Signal {
        match self.language() {
            Some(Language::LogQL) => Signal::Log,
            _ => Signal::Metric,
        }
    }

    /// Structural validation without a profile registry.
    pub fn validate(&self) -> Result<(), Fault> {
        let invalid = || Fault::from(Cause::Invalid(InvalidReason::Batch));
        if self.version == 0
            || self.language().is_none()
            || self.profile.len() > 128
            || self.feature_set.is_empty()
            || self.feature_set.len() > 128
            || self.expression.is_empty()
            || self.expression.len() > MAX_EXPRESSION_BYTES
        {
            return Err(invalid());
        }
        if self.interval_ns < MIN_INTERVAL_NS
            || self.interval_ns > MAX_INTERVAL_NS
            || self.interval_ns % 1_000_000_000 != 0
            || self.for_ns < 0
            || self.for_ns > MAX_HOLD_NS
            || self.keep_firing_for_ns < 0
            || self.keep_firing_for_ns > MAX_HOLD_NS
        {
            return Err(invalid());
        }
        match self.kind {
            RuleKind::Alert => {
                if !valid_severity(&self.severity)
                    || !self.record_name.is_empty()
                    || !self.labels.is_empty()
                {
                    return Err(invalid());
                }
            }
            RuleKind::Recording => {
                if !self.severity.is_empty()
                    || self.for_ns != 0
                    || self.keep_firing_for_ns != 0
                    || !is_valid_metric_name(&self.record_name)
                    || self.labels.len() > MAX_RULE_LABELS
                {
                    return Err(invalid());
                }
                for (i, l) in self.labels.iter().enumerate() {
                    if l.name == "__name__"
                        || !is_valid_label_name(&l.name)
                        || l.value.len() > MAX_LABEL_VALUE_BYTES
                        || (i > 0 && self.labels[i - 1].name >= l.name)
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        Ok(())
    }

    /// Save-time validation: validates structure, resolves the pinned profile/feature-set,
    /// parses and typechecks the expression, and requires an instant vector result.
    pub fn check(&self, registry: &Registry) -> Result<(), Fault> {
        self.validate()?;
        let invalid = || Fault::from(Cause::Invalid(InvalidReason::Batch));
        let prof = registry
            .resolve(&self.profile, &self.feature_set)
            .map_err(|_| invalid())?;
        match self.language() {
            Some(Language::PromQL) => {
                let ast =
                    sp_query::promql::parse(&self.expression, &prof).map_err(|_| invalid())?;
                let (typed, _) = sp_query::promql::check(&ast, &prof).map_err(|_| invalid())?;
                if typed.value_type != sp_query::promql::ValueType::Vector {
                    return Err(invalid());
                }
            }
            Some(Language::LogQL) => {
                let ast = sp_query::logql::parse(&self.expression, &prof).map_err(|_| invalid())?;
                let (typed, _) = sp_query::logql::check(&ast, &prof).map_err(|_| invalid())?;
                if typed.value_type != sp_query::logql::LogqlType::Vector {
                    return Err(invalid());
                }
            }
            None => return Err(invalid()),
        }
        Ok(())
    }

    /// Canonical SHA-256 digest of the rule's immutable definition fields.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"sp-rules/def/v1");
        h.update(self.id.as_bytes());
        h.update(self.project.as_bytes());
        h.update(self.version.to_be_bytes());
        h.update([match self.kind {
            RuleKind::Alert => 1,
            RuleKind::Recording => 2,
        }]);
        h.update((self.profile.len() as u32).to_be_bytes());
        h.update(self.profile.as_bytes());
        h.update((self.feature_set.len() as u32).to_be_bytes());
        h.update(self.feature_set.as_bytes());
        h.update((self.expression.len() as u32).to_be_bytes());
        h.update(self.expression.as_bytes());
        h.update(self.interval_ns.to_be_bytes());
        h.update(self.for_ns.to_be_bytes());
        h.update(self.keep_firing_for_ns.to_be_bytes());
        h.update([match self.missing_data {
            MissingData::Unknown => 1,
            MissingData::Error => 2,
        }]);
        h.update((self.severity.len() as u32).to_be_bytes());
        h.update(self.severity.as_bytes());
        h.update((self.record_name.len() as u32).to_be_bytes());
        h.update(self.record_name.as_bytes());
        h.update((self.labels.len() as u32).to_be_bytes());
        for l in &self.labels {
            h.update((l.name.len() as u32).to_be_bytes());
            h.update(l.name.as_bytes());
            h.update((l.value.len() as u32).to_be_bytes());
            h.update(l.value.as_bytes());
        }
        h.finalize().into()
    }
}

/// Reference to an applied rule evaluation `(version, at_ns)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalRef {
    pub version: u64,
    pub at_ns: i64,
    pub observed_at_ns: i64,
    pub outcome: EvalOutcome,
}

/// Per-series alert state tracked in committed rule state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesState {
    pub labels: Vec<Label>,
    pub phase: AlertPhase,
    pub since_ns: i64,
    pub recovery_since_ns: i64,
}

/// Replay window recorded in rule state so backfills inside it are classified as `Replay`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayWindow {
    pub from_ns: i64,
    pub to_ns: i64,
}

/// Recorded missed evaluation grid interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissedInterval {
    pub from_ns: i64,
    pub to_ns: i64,
    pub count: u64,
}

/// Committed durable state of one rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleState {
    pub org: Id,
    pub project: Id,
    pub rule_id: Id,
    pub version: u64,
    pub definition: [u8; 32],
    pub revision: u64,
    pub applied: Option<EvalRef>,
    pub series: BTreeMap<String, SeriesState>,
    pub cursors: Vec<Cursor>,
    pub health: RuleHealth,
    pub reason: String,
    pub sequence: u64,
    pub replays: Vec<ReplayWindow>,
    pub missed: Vec<MissedInterval>,
}

impl RuleState {
    pub fn empty(org: Id, project: Id, rule_id: Id) -> Self {
        Self {
            org,
            project,
            rule_id,
            version: 0,
            definition: [0u8; 32],
            revision: 0,
            applied: None,
            series: BTreeMap::new(),
            cursors: Vec::new(),
            health: RuleHealth::Ok,
            reason: String::new(),
            sequence: 0,
            replays: Vec::new(),
            missed: Vec::new(),
        }
    }
}

/// One metric sample emitted by a recording rule evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedSample {
    pub labels: Vec<Label>,
    pub float_bits: u64,
    pub histogram: Option<NativeHistogram>,
    pub start_timestamp_ns: Option<i64>,
}

/// Deterministic recording-emission outbox intent derived from a recording evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingIntent {
    pub intent_id: Id,
    pub batch_id: Id,
    pub route_slot: u16,
    pub record_count: usize,
    pub payload_digest: [u8; 32],
}

/// Deterministic condition-transition outbox intent derived from an alert state transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionIntent {
    pub intent_id: Id,
    pub condition_id: Id,
    pub epoch: Id,
    pub sequence: u64,
    pub at_ns: i64,
    pub status: String,
    pub severity: String,
    pub labels: Vec<Label>,
    pub notify: bool,
    pub mode: EvalMode,
}

/// Immutable evaluation record for one `(rule, version, at_ns)` grid point (`C07-6`, `D8-8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub org: Id,
    pub project: Id,
    pub rule_id: Id,
    pub version: u64,
    pub at_ns: i64,
    pub observed_at_ns: i64,
    pub mode: EvalMode,
    pub kind: RuleKind,
    pub signal: Signal,
    pub definition: [u8; 32],
    pub lease: FenceToken,
    pub outcome: EvalOutcome,
    pub reason: String,
    pub recovery_blocked: bool,
    pub cursors: Vec<Cursor>,
    pub members: Vec<Vec<Label>>,
    pub recorded: Vec<RecordedSample>,
    pub producer: Option<RecordingProducer>,
    pub recording_intents: Vec<RecordingIntent>,
    pub condition_intents: Vec<ConditionIntent>,
}

impl Evaluation {
    pub fn eval_ref(&self) -> EvalRef {
        EvalRef {
            version: self.version,
            at_ns: self.at_ns,
            observed_at_ns: self.observed_at_ns,
            outcome: self.outcome,
        }
    }

    /// Canonical SHA-256 digest of the evaluation payload (for idempotence/conflict checks).
    pub fn payload_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"sp-rules/eval/v1");
        h.update(self.org.as_bytes());
        h.update(self.project.as_bytes());
        h.update(self.rule_id.as_bytes());
        h.update(self.version.to_be_bytes());
        h.update(self.at_ns.to_be_bytes());
        h.update([match self.mode {
            EvalMode::Live => 1,
            EvalMode::Backfill => 2,
            EvalMode::Replay => 3,
        }]);
        h.update(self.definition);
        h.update([match self.outcome {
            EvalOutcome::Complete => 1,
            EvalOutcome::Unknown => 2,
            EvalOutcome::Error => 3,
        }]);
        h.update([u8::from(self.recovery_blocked)]);
        h.update((self.reason.len() as u32).to_be_bytes());
        h.update(self.reason.as_bytes());
        h.update((self.members.len() as u32).to_be_bytes());
        for m in &self.members {
            let k = series_key(m);
            h.update((k.len() as u32).to_be_bytes());
            h.update(k.as_bytes());
        }
        h.update((self.recorded.len() as u32).to_be_bytes());
        for r in &self.recorded {
            let k = series_key(&r.labels);
            h.update((k.len() as u32).to_be_bytes());
            h.update(k.as_bytes());
            h.update(r.float_bits.to_be_bytes());
            match r.start_timestamp_ns {
                Some(st) => {
                    h.update([1u8]);
                    h.update(st.to_be_bytes());
                }
                None => h.update([0u8]),
            }
            match &r.histogram {
                None => h.update([0u8]),
                Some(hist) => {
                    h.update([1u8]);
                    h.update(hist.schema.to_be_bytes());
                    h.update(hist.zero_threshold_bits.to_be_bytes());
                    h.update(hist.sum_bits.to_be_bytes());
                    h.update([match hist.reset_hint {
                        sp_model::CounterResetHint::Unknown => 0,
                        sp_model::CounterResetHint::Reset => 1,
                        sp_model::CounterResetHint::NotReset => 2,
                        sp_model::CounterResetHint::Gauge => 3,
                    }]);
                    h.update([u8::from(hist.stale)]);
                    h.update((hist.positive_spans.len() as u32).to_be_bytes());
                    for sp in &hist.positive_spans {
                        h.update(sp.offset.to_be_bytes());
                        h.update(sp.length.to_be_bytes());
                    }
                    h.update((hist.negative_spans.len() as u32).to_be_bytes());
                    for sp in &hist.negative_spans {
                        h.update(sp.offset.to_be_bytes());
                        h.update(sp.length.to_be_bytes());
                    }
                    h.update((hist.custom_bounds_bits.len() as u32).to_be_bytes());
                    for &cb in &hist.custom_bounds_bits {
                        h.update(cb.to_be_bytes());
                    }
                    match &hist.flavor {
                        sp_model::HistogramFlavor::Integer {
                            count,
                            zero_count,
                            positive_buckets,
                            negative_buckets,
                        } => {
                            h.update([1u8]);
                            h.update(count.to_be_bytes());
                            h.update(zero_count.to_be_bytes());
                            hash_int_buckets(&mut h, positive_buckets);
                            hash_int_buckets(&mut h, negative_buckets);
                        }
                        sp_model::HistogramFlavor::Float {
                            count_bits,
                            zero_count_bits,
                            positive_buckets,
                            negative_buckets,
                        } => {
                            h.update([2u8]);
                            h.update(count_bits.to_be_bytes());
                            h.update(zero_count_bits.to_be_bytes());
                            h.update((positive_buckets.len() as u32).to_be_bytes());
                            for &b in positive_buckets {
                                h.update(b.to_be_bytes());
                            }
                            h.update((negative_buckets.len() as u32).to_be_bytes());
                            for &b in negative_buckets {
                                h.update(b.to_be_bytes());
                            }
                        }
                    }
                }
            }
        }
        h.finalize().into()
    }
}

fn hash_int_buckets(h: &mut Sha256, b: &sp_model::IntegerBuckets) {
    match b {
        sp_model::IntegerBuckets::Delta(v) => {
            h.update([1u8]);
            h.update((v.len() as u32).to_be_bytes());
            for &d in v {
                h.update(d.to_be_bytes());
            }
        }
        sp_model::IntegerBuckets::Absolute(v) => {
            h.update([2u8]);
            h.update((v.len() as u32).to_be_bytes());
            for &c in v {
                h.update(c.to_be_bytes());
            }
        }
    }
}

/// Output of the pure `reduce` step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    pub state: RuleState,
    pub changed: Vec<String>,
    pub conditions: Vec<ConditionIntent>,
}

/// Canonical deterministic string key for a sorted label set.
pub fn series_key(labels: &[Label]) -> String {
    let mut sorted = labels.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::new();
    for (i, l) in sorted.iter().enumerate() {
        if i > 0 {
            out.push('\x1f');
        }
        out.push_str(&l.name);
        out.push('=');
        out.push_str(&l.value);
    }
    out
}

/// Deterministically derives a non-zero 128-bit `Id` from a domain separator and byte parts.
pub fn derive_id(domain: &str, parts: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    h.update(b"sp-rules/id/v1:");
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain.as_bytes());
    for part in parts {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    let digest = h.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    Id::from_bytes(bytes).expect("guaranteed non-zero")
}
