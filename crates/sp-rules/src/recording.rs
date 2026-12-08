// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Deterministic recording-rule batch derivation and atomic control outbox intent
//! construction (`C07-6`, `D8-8`).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_model::{
    Cause, Fault, Id, InvalidReason, Label, Labels, MetricPoint, MetricSampleKind, ROUTE_SLOTS,
    RouteSlot, Value, WireResource,
};

use crate::types::{EvalOutcome, Evaluation, Rule, RuleKind, Transition, derive_id, series_key};

/// Closed outbox intent kind produced atomically by a fenced rule evaluation (`C07-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RuleIntentKind {
    RecordingEmit = 1,
    ConditionTransition = 2,
}

/// Recording or condition outbox intent matching `sp-control::rules_ledger::RuleOutboxIntent` (`C07-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOutboxIntent {
    pub intent_id: Id,
    pub delivery_id: Id,
    pub kind: RuleIntentKind,
    pub target_id: Id,
    pub payload_digest: [u8; 32],
    pub payload: Vec<u8>,
}

/// Maximum records per C03 recording batch.
pub const MAX_BATCH_RECORDS: usize = 512;

/// One deterministic metric record ready for normal C03 ingestion admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingRecord {
    pub record_id: Id,
    pub observed_at_ns: i64,
    pub resource: WireResource,
    pub metric: MetricPoint,
    pub owner_key: Vec<u8>,
}

/// One deterministic route-slot-grouped recording batch ready for C03 admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingBatch {
    pub batch_id: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub policy_revision: u64,
    pub route_slot: RouteSlot,
    pub records: Vec<RecordingRecord>,
    pub payload_digest: [u8; 32],
}

/// Computes deterministic route slot (0..64) from canonical series owner key.
fn route_slot_for(org: Id, project: Id, owner_key: &[u8]) -> RouteSlot {
    let mut h = Sha256::new();
    h.update(b"sp-rules/slot/v1");
    h.update(org.as_bytes());
    h.update(project.as_bytes());
    h.update(owner_key);
    let d = h.finalize();
    let raw = u16::from_be_bytes([d[0], d[1]]) % ROUTE_SLOTS;
    RouteSlot::new(raw).expect("modulo ROUTE_SLOTS is valid")
}

/// Derives deterministic C03 recording batches from a complete recording rule evaluation.
///
/// Re-running over the same `(org, project, rule, version, at)` always yields byte-identical
/// batch IDs, record IDs, route slots, and payload digests so replays after any crash
/// deduplicate cleanly (`C07-6`, `D8-8`).
pub fn build_recording_batches(
    eval: &Evaluation,
    rule: &Rule,
) -> Result<Vec<RecordingBatch>, Fault> {
    let invalid = || Fault::from(Cause::Invalid(InvalidReason::Batch));
    let Some(ref producer) = eval.producer else {
        return Err(invalid());
    };
    if rule.kind != RuleKind::Recording
        || eval.kind != RuleKind::Recording
        || eval.outcome != EvalOutcome::Complete
        || eval.rule_id != rule.id
        || eval.version != rule.version
        || eval.at_ns < 0
        || rule.record_name.is_empty()
        || producer.policy_revision == 0
    {
        return Err(invalid());
    }

    let mut samples = eval.recorded.clone();
    samples.sort_by_key(|r| series_key(&r.labels));

    let ver_bytes = eval.version.to_be_bytes();
    let at_bytes = eval.at_ns.to_be_bytes();

    let mut by_slot: BTreeMap<u16, Vec<RecordingRecord>> = BTreeMap::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for sample in samples {
        let mut merged_labels = sample.labels;
        // Apply rule-configured override labels; strip `__name__`.
        merged_labels.retain(|l| l.name != "__name__");
        for ov in &rule.labels {
            merged_labels.retain(|l| l.name != ov.name);
            merged_labels.push(ov.clone());
        }
        merged_labels.sort_by(|a, b| a.name.cmp(&b.name));
        let key = series_key(&merged_labels);
        if !seen.insert(key.clone()) {
            return Err(invalid());
        }
        let labels = Labels::new(merged_labels).map_err(|_| invalid())?;
        let (sample_kind, value, metric_type) = if let Some(h) = sample.histogram {
            let kind = match h.flavor {
                sp_model::HistogramFlavor::Integer { .. } => MetricSampleKind::IntegerHistogram,
                sp_model::HistogramFlavor::Float { .. } => MetricSampleKind::FloatHistogram,
            };
            (kind, Value::Histogram(Box::new(h)), "histogram".to_owned())
        } else {
            (
                MetricSampleKind::Float,
                Value::Float {
                    bits: sample.float_bits,
                },
                "gauge".to_owned(),
            )
        };
        let metric = MetricPoint {
            name: rule.record_name.clone(),
            labels,
            sample_kind,
            value,
            unit: "1".to_owned(),
            metric_type,
            exemplar_trace_id: None,
            exemplar_span_id: None,
        };
        let owner_key = metric.series_owner_key();
        let slot = route_slot_for(eval.org, eval.project, &owner_key);
        let record_id = derive_id(
            "record",
            &[
                eval.org.as_bytes(),
                eval.project.as_bytes(),
                eval.rule_id.as_bytes(),
                &ver_bytes,
                &at_bytes,
                key.as_bytes(),
            ],
        );
        by_slot
            .entry(slot.get())
            .or_default()
            .push(RecordingRecord {
                record_id,
                observed_at_ns: eval.at_ns,
                resource: producer.resource.clone(),
                metric,
                owner_key,
            });
    }

    let mut out = Vec::new();
    for (slot_u16, records) in by_slot {
        let route_slot = RouteSlot::new(slot_u16).expect("valid slot");
        let slot_bytes = (slot_u16 as u64).to_be_bytes();
        for (chunk_idx, chunk) in records.chunks(MAX_BATCH_RECORDS).enumerate() {
            let chunk_bytes = (chunk_idx as u64).to_be_bytes();
            let batch_id = derive_id(
                "batch",
                &[
                    eval.org.as_bytes(),
                    eval.project.as_bytes(),
                    eval.rule_id.as_bytes(),
                    &ver_bytes,
                    &at_bytes,
                    &slot_bytes,
                    &chunk_bytes,
                ],
            );
            let mut h = Sha256::new();
            h.update(b"sp-rules/rec-batch/v1");
            h.update(batch_id.as_bytes());
            h.update(slot_u16.to_be_bytes());
            for rec in chunk {
                h.update(rec.record_id.as_bytes());
                h.update(rec.observed_at_ns.to_be_bytes());
                h.update(&rec.owner_key);
            }
            let payload_digest: [u8; 32] = h.finalize().into();
            out.push(RecordingBatch {
                batch_id,
                project: eval.project,
                source: producer.source,
                producer: producer.producer,
                policy_revision: producer.policy_revision,
                route_slot,
                records: chunk.to_vec(),
                payload_digest,
            });
        }
    }
    Ok(out)
}

/// Converts recording and condition intents from one evaluation + transition into
/// `sp-control` `RuleOutboxIntent` entries for atomic `CommitRuleEval` persistence (`C07-6`).
pub fn to_outbox_intents(
    eval: &Evaluation,
    transition: &Transition,
    rule: &Rule,
) -> Vec<RuleOutboxIntent> {
    let mut out = Vec::new();
    for ri in &eval.recording_intents {
        let delivery_id = derive_id("delivery", &[ri.intent_id.as_bytes()]);
        let payload = serde_json::json!({
            "kind": "recording",
            "rule_id": rule.id.to_string(),
            "version": eval.version,
            "at_ns": eval.at_ns,
            "batch_id": ri.batch_id.to_string(),
            "route_slot": ri.route_slot,
            "records": ri.record_count,
        })
        .to_string()
        .into_bytes();
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        out.push(RuleOutboxIntent {
            intent_id: ri.intent_id,
            delivery_id,
            kind: RuleIntentKind::RecordingEmit,
            target_id: ri.batch_id,
            payload_digest: digest,
            payload,
        });
    }
    for ci in &transition.conditions {
        let delivery_id = derive_id("delivery", &[ci.intent_id.as_bytes()]);
        let payload = serde_json::json!({
            "kind": "condition",
            "condition_id": ci.condition_id.to_string(),
            "epoch": ci.epoch.to_string(),
            "sequence": ci.sequence,
            "at_ns": ci.at_ns,
            "status": ci.status,
            "severity": ci.severity,
            "notify": ci.notify,
        })
        .to_string()
        .into_bytes();
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        out.push(RuleOutboxIntent {
            intent_id: ci.intent_id,
            delivery_id,
            kind: RuleIntentKind::ConditionTransition,
            target_id: ci.condition_id,
            payload_digest: digest,
            payload,
        });
    }
    out
}

/// Helper to build sorted `Vec<Label>` cleanly.
pub fn sorted_labels(mut labels: Vec<Label>) -> Vec<Label> {
    labels.sort_by(|a, b| a.name.cmp(&b.name));
    labels
}
