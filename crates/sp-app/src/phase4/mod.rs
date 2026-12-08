// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 4 production runtime and mounts for `QueryBackend` (`sp-query`) and `RulesBackend`
//! (`sp-rules`), pinned profile registry hydration from `profiles/query/*.json`, durable
//! exemplar indexing, restricted-raw batch source attribution, saved views, and background
//! rule evaluation (`rules_worker`).

#![forbid(unsafe_code)]

pub mod query_backend;
pub mod rules_backend;
pub mod rules_worker;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};
use sp_model::{Id, Label, SpanId, Value, WireBatch, WirePayload};
use sp_query::profile::Registry;
use sp_rules::conditions::ConditionState;
use sp_rules::scheduler::{ProjectWorkerPool, WorkerLimits};
use sp_rules::types::{
    AlertPhase, EvalOutcome, EvalRef, MissedInterval, ReplayWindow, RuleHealth, RuleState,
    SeriesState,
};
use tokio::task::JoinHandle;

use crate::phase5::state_store::write_json_atomic;

pub use query_backend::AppQueryBackend;
pub use rules_backend::{AppRulesBackend, RuleLabelDto, StoredRuleEntry, StoredRuleSpec};
pub use rules_worker::{replay_rule_window, run_rules_pass_once, spawn_rules_worker};

const MANIFEST_PROMQL_3_1_0: &str =
    include_str!("../../../../profiles/query/promql-prometheus-3.1.0.json");
const MANIFEST_PROMQL_3_13_5: &str =
    include_str!("../../../../profiles/query/promql-prometheus-3.13.5.json");
const MANIFEST_LOGQL_3_5_2: &str = include_str!("../../../../profiles/query/logql-loki-3.5.2.json");

static PINNED_REGISTRY: OnceLock<Registry> = OnceLock::new();

/// Returns the process-wide pinned query profile registry loaded from the exact
/// `profiles/query/*.json` manifests (with built-in fallback).
pub fn pinned_profile_registry() -> &'static Registry {
    PINNED_REGISTRY.get_or_init(|| {
        Registry::from_json_manifests(&[
            MANIFEST_PROMQL_3_1_0,
            MANIFEST_PROMQL_3_13_5,
            MANIFEST_LOGQL_3_5_2,
        ])
        .unwrap_or_else(|_| Registry::builtin())
    })
}

/// Durable exemplar record indexed at metric batch admission (`C06-1`, `O24-1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredExemplar {
    #[serde(with = "crate::phase5::serde_id")]
    pub org: Id,
    #[serde(with = "crate::phase5::serde_id")]
    pub project: Id,
    #[serde(with = "crate::phase5::serde_id")]
    pub record_id: Id,
    pub timestamp_ns: i64,
    pub float_bits: u64,
    #[serde(with = "crate::phase5::serde_id")]
    pub trace_id: Id,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::phase5::serde_id::opt_span_id"
    )]
    pub span_id: Option<SpanId>,
    pub labels: Vec<(String, String)>,
}

/// Serializable persisted snapshot of a rule's committed [`RuleState`] + fence term.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedRuleEvalState {
    #[serde(with = "crate::phase5::serde_id")]
    pub org: Id,
    #[serde(with = "crate::phase5::serde_id")]
    pub project: Id,
    #[serde(with = "crate::phase5::serde_id")]
    pub rule_id: Id,
    pub version: u64,
    pub definition_hex: String,
    pub revision: u64,
    pub applied_version: Option<u64>,
    pub applied_at_ns: Option<i64>,
    pub applied_observed_at_ns: Option<i64>,
    pub applied_outcome: Option<EvalOutcome>,
    pub series: Vec<PersistedSeriesState>,
    pub health: RuleHealth,
    pub reason: String,
    pub sequence: u64,
    pub replays: Vec<(i64, i64)>,
    pub missed: Vec<(i64, i64, u64)>,
    pub highest_term: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedSeriesState {
    pub key: String,
    pub labels: Vec<(String, String)>,
    pub phase: AlertPhase,
    pub since_ns: i64,
    pub recovery_since_ns: i64,
}

impl PersistedRuleEvalState {
    pub fn from_state(st: &RuleState, highest_term: u64) -> Self {
        Self {
            org: st.org,
            project: st.project,
            rule_id: st.rule_id,
            version: st.version,
            definition_hex: sp_model::format_hash_hex(&st.definition),
            revision: st.revision,
            applied_version: st.applied.map(|a| a.version),
            applied_at_ns: st.applied.map(|a| a.at_ns),
            applied_observed_at_ns: st.applied.map(|a| a.observed_at_ns),
            applied_outcome: st.applied.map(|a| a.outcome),
            series: st
                .series
                .iter()
                .map(|(k, s)| PersistedSeriesState {
                    key: k.clone(),
                    labels: s
                        .labels
                        .iter()
                        .map(|l| (l.name.clone(), l.value.clone()))
                        .collect(),
                    phase: s.phase,
                    since_ns: s.since_ns,
                    recovery_since_ns: s.recovery_since_ns,
                })
                .collect(),
            health: st.health,
            reason: st.reason.clone(),
            sequence: st.sequence,
            replays: st.replays.iter().map(|r| (r.from_ns, r.to_ns)).collect(),
            missed: st
                .missed
                .iter()
                .map(|m| (m.from_ns, m.to_ns, m.count))
                .collect(),
            highest_term,
        }
    }

    pub fn into_state(self) -> (RuleState, u64) {
        let mut def = [0u8; 32];
        if let Ok(bytes) = decode_hex_32(&self.definition_hex) {
            def = bytes;
        }
        let applied = match (
            self.applied_version,
            self.applied_at_ns,
            self.applied_observed_at_ns,
            self.applied_outcome,
        ) {
            (Some(version), Some(at_ns), Some(observed_at_ns), Some(outcome)) => Some(EvalRef {
                version,
                at_ns,
                observed_at_ns,
                outcome,
            }),
            _ => None,
        };
        let mut series = BTreeMap::new();
        for s in self.series {
            series.insert(
                s.key,
                SeriesState {
                    labels: labels_from_pairs(&s.labels),
                    phase: s.phase,
                    since_ns: s.since_ns,
                    recovery_since_ns: s.recovery_since_ns,
                },
            );
        }
        (
            RuleState {
                org: self.org,
                project: self.project,
                rule_id: self.rule_id,
                version: self.version,
                definition: def,
                revision: self.revision,
                applied,
                series,
                cursors: Vec::new(),
                health: self.health,
                reason: self.reason,
                sequence: self.sequence,
                replays: self
                    .replays
                    .into_iter()
                    .map(|(from_ns, to_ns)| ReplayWindow { from_ns, to_ns })
                    .collect(),
                missed: self
                    .missed
                    .into_iter()
                    .map(|(from_ns, to_ns, count)| MissedInterval {
                        from_ns,
                        to_ns,
                        count,
                    })
                    .collect(),
            },
            self.highest_term,
        )
    }
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], ()> {
    if hex.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

/// Shared synchronized Phase 4 runtime hosted on [`crate::node::AppCore`].
///
/// Consolidates durable atomic (`0600` + `sync_all`) state for rules, fenced rule evaluation
/// state + reduced conditions, bounded per-project rule worker pool, saved views, deduplicated
/// metric exemplars, and `RestrictedRaw` batch source attribution.
pub struct Phase4Runtime {
    state_dir: PathBuf,
    pub rules: Mutex<BTreeMap<String, StoredRuleEntry>>,
    pub rule_states: Mutex<BTreeMap<(Id, Id), RuleState>>,
    pub rule_highest_terms: Mutex<BTreeMap<(Id, Id), u64>>,
    pub committed_evals: Mutex<BTreeMap<(Id, Id, u64, i64), sp_rules::types::Evaluation>>,
    pub conditions: Mutex<BTreeMap<(Id, Id, Id), ConditionState>>,
    pub worker_pool: Mutex<ProjectWorkerPool>,
    pub exemplars: Mutex<Vec<StoredExemplar>>,
    pub restricted_raw_batches: Mutex<BTreeMap<Id, Id>>,
    pub restricted_raw_records: Mutex<BTreeMap<Id, Id>>,
    pub saved_views: Mutex<BTreeMap<String, serde_json::Value>>,
    pub saved_view_cmds: Mutex<BTreeMap<String, serde_json::Value>>,
    pub rules_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Phase4Runtime {
    pub fn open(data_dir: &Path) -> Self {
        let state_dir = data_dir.join("phase5_state");
        let _ = std::fs::create_dir_all(&state_dir);

        let rules: BTreeMap<String, StoredRuleEntry> = std::fs::read(state_dir.join("rules.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        let mut rule_states = BTreeMap::new();
        let mut rule_highest_terms = BTreeMap::new();
        if let Ok(raw) = std::fs::read(state_dir.join("rule_eval_state.json"))
            && let Ok(rows) = serde_json::from_slice::<Vec<PersistedRuleEvalState>>(&raw)
        {
            for row in rows {
                let key = (row.org, row.rule_id);
                let (st, term) = row.into_state();
                rule_states.insert(key, st);
                if term > 0 {
                    rule_highest_terms.insert(key, term);
                }
            }
        }

        let exemplars: Vec<StoredExemplar> = std::fs::read(state_dir.join("exemplars.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        let restricted_raw_batches: BTreeMap<Id, Id> =
            std::fs::read(state_dir.join("restricted_raw_batches.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Vec<(String, String)>>(&b).ok())
                .map(|rows| {
                    rows.into_iter()
                        .filter_map(|(b, s)| Some((b.parse::<Id>().ok()?, s.parse::<Id>().ok()?)))
                        .collect()
                })
                .unwrap_or_default();
        let restricted_raw_records: BTreeMap<Id, Id> =
            std::fs::read(state_dir.join("restricted_raw_records.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Vec<(String, String)>>(&b).ok())
                .map(|rows| {
                    rows.into_iter()
                        .filter_map(|(r, s)| Some((r.parse::<Id>().ok()?, s.parse::<Id>().ok()?)))
                        .collect()
                })
                .unwrap_or_default();

        let (saved_views, saved_view_cmds) = std::fs::read(state_dir.join("saved_views.json"))
            .ok()
            .and_then(|b| {
                serde_json::from_slice::<(
                    BTreeMap<String, serde_json::Value>,
                    BTreeMap<String, serde_json::Value>,
                )>(&b)
                .ok()
            })
            .unwrap_or_default();

        let worker_pool = ProjectWorkerPool::new(WorkerLimits::default())
            .expect("default WorkerLimits are valid");

        Self {
            state_dir,
            rules: Mutex::new(rules),
            rule_states: Mutex::new(rule_states),
            rule_highest_terms: Mutex::new(rule_highest_terms),
            committed_evals: Mutex::new(BTreeMap::new()),
            conditions: Mutex::new(BTreeMap::new()),
            worker_pool: Mutex::new(worker_pool),
            exemplars: Mutex::new(exemplars),
            restricted_raw_batches: Mutex::new(restricted_raw_batches),
            restricted_raw_records: Mutex::new(restricted_raw_records),
            saved_views: Mutex::new(saved_views),
            saved_view_cmds: Mutex::new(saved_view_cmds),
            rules_handle: Mutex::new(None),
        }
    }

    pub fn persist_rules(&self) {
        let snap = self
            .rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let _ = write_json_atomic(&self.state_dir.join("rules.json"), &snap);
    }

    pub fn persist_rule_eval_states(&self) {
        let states = self
            .rule_states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let terms = self
            .rule_highest_terms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let rows: Vec<PersistedRuleEvalState> = states
            .iter()
            .map(|(k, st)| {
                let term = terms.get(k).copied().unwrap_or(0);
                PersistedRuleEvalState::from_state(st, term)
            })
            .collect();
        let _ = write_json_atomic(&self.state_dir.join("rule_eval_state.json"), &rows);
    }

    pub fn persist_saved_views(&self) {
        let views = self
            .saved_views
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let cmds = self
            .saved_view_cmds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let _ = write_json_atomic(&self.state_dir.join("saved_views.json"), &(views, cmds));
    }

    /// Synchronized, deduplicated exemplar insertion with atomic `0600` persistence.
    pub fn add_exemplars(&self, incoming: Vec<StoredExemplar>) {
        if incoming.is_empty() {
            return;
        }
        let mut guard = self
            .exemplars
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut existing_keys: BTreeSet<(Id, Id, Id)> = guard
            .iter()
            .map(|e| (e.org, e.project, e.record_id))
            .collect();
        let mut added = false;
        for ex in incoming {
            if existing_keys.insert((ex.org, ex.project, ex.record_id)) {
                guard.push(ex);
                added = true;
            }
        }
        if added {
            let _ = write_json_atomic(&self.state_dir.join("exemplars.json"), &*guard);
        }
    }

    pub fn snapshot_exemplars(&self) -> Vec<StoredExemplar> {
        self.exemplars
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records the exact `RestrictedRaw` source ID for a committed log batch and its record IDs (`C02-5` isolation).
    pub fn record_restricted_raw_batch(&self, batch_id: Id, source_id: Id, record_ids: &[Id]) {
        {
            let mut guard = self
                .restricted_raw_batches
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.insert(batch_id, source_id) != Some(source_id) {
                let rows: Vec<(String, String)> = guard
                    .iter()
                    .map(|(b, s)| (b.to_string(), s.to_string()))
                    .collect();
                let _ =
                    write_json_atomic(&self.state_dir.join("restricted_raw_batches.json"), &rows);
            }
        }
        if !record_ids.is_empty() {
            let mut rguard = self
                .restricted_raw_records
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut changed = false;
            for &rid in record_ids {
                if rguard.insert(rid, source_id) != Some(source_id) {
                    changed = true;
                }
            }
            if changed {
                let rows: Vec<(String, String)> = rguard
                    .iter()
                    .map(|(r, s)| (r.to_string(), s.to_string()))
                    .collect();
                let _ =
                    write_json_atomic(&self.state_dir.join("restricted_raw_records.json"), &rows);
            }
        }
    }

    pub fn restricted_raw_source_for_batch(&self, batch_id: Id) -> Option<Id> {
        self.restricted_raw_batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&batch_id)
            .copied()
    }

    pub fn restricted_raw_source_for_record(&self, record_id: Id) -> Option<Id> {
        self.restricted_raw_records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&record_id)
            .copied()
    }
}

/// Extracts any exemplars attached to admitted metric points in `wire_batch`.
pub fn extract_batch_exemplars(org: Id, project: Id, batch: &WireBatch) -> Vec<StoredExemplar> {
    let mut out = Vec::new();
    for rec in &batch.records {
        if let WirePayload::Metric(mp) = &rec.payload
            && let Some(trace_id) = mp.exemplar_trace_id
        {
            let float_bits = match &mp.value {
                Value::Float { bits } => *bits,
                Value::Count(c) => (*c as f64).to_bits(),
                Value::Histogram(h) => h.sum_bits,
            };
            let mut labels: Vec<(String, String)> =
                Vec::with_capacity(mp.labels.as_slice().len() + 1);
            labels.push(("__name__".to_owned(), mp.name.clone()));
            for l in mp.labels.as_slice() {
                if l.name != "__name__" {
                    labels.push((l.name.clone(), l.value.clone()));
                }
            }
            labels.sort();
            out.push(StoredExemplar {
                org,
                project,
                record_id: rec.id,
                timestamp_ns: rec.observed_at_ns,
                float_bits,
                trace_id,
                span_id: mp.exemplar_span_id,
                labels,
            });
        }
    }
    out
}

pub(crate) fn labels_from_pairs(pairs: &[(String, String)]) -> Vec<Label> {
    pairs
        .iter()
        .map(|(n, v)| Label {
            name: n.clone(),
            value: v.clone(),
        })
        .collect()
}
