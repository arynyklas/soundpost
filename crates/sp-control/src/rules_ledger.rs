//! Phase 4 per-record rules, evaluation fence, condition-state, and saved-view ledger tables
//! (`plan4` Task 4.7; obligations `C07-6`, `O108-1`, `O85-2`, `O37-1`, `D7.2-12`).
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams` (zero clocks, randomness, filesystem,
//! network, threads, or processes).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::command::{
    CommandError, push_bytes, push_str, read_bool, read_bytes, read_fixed_32, read_i64, read_id,
    read_str, read_u8, read_u16, read_u32, read_u64,
};
use crate::table::LedgerTable;

// ------------------------------------------------------------------------------------------------
// Bounds & Constants (`O37-1`, `O108-1`, `C07-6`)
// ------------------------------------------------------------------------------------------------

/// Hard per-project condition state memory/storage ceiling (8 MiB, `O37-1`).
pub const MAX_PROJECT_CONDITION_STATE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum serialized payload bytes for a single rule's `ConditionState` record (12 KiB, fits
/// inside `MAX_CONTROL_ENTRY_BYTES` and `CONTROL_SNAPSHOT_RECORD_LIMIT`).
pub const MAX_CONDITION_STATE_PAYLOAD_BYTES: usize = 12 * 1024;

/// Hard aggregate ceiling on an encoded `RuleDefinition` value so every validated `UpsertRule`
/// fits strictly inside both `MAX_CONTROL_ENTRY_BYTES` (16 KiB) and `RulesLedger::MAX_VALUE_BYTES`
/// (15 KiB) without risking reload corruption on restart or snapshot restore.
pub const MAX_RULE_DEF_ENCODED_BYTES: usize = 14 * 1024;

pub const MAX_RULE_NAME_BYTES: usize = 128;
pub const MAX_RULE_PROFILE_BYTES: usize = 64;
pub const MAX_RULE_EXPR_BYTES: usize = 4096;
pub const MAX_RULE_LABELS: usize = 32;
pub const MAX_RULE_ANNOTATIONS: usize = 32;
pub const MAX_RULE_KV_KEY_BYTES: usize = 64;
pub const MAX_RULE_KV_VAL_BYTES: usize = 256;
pub const MAX_RULE_OUTBOX_INTENTS: usize = 4;
pub const MAX_RULE_INTENT_PAYLOAD_BYTES: usize = 512;

pub const MAX_SAVED_VIEW_NAME_BYTES: usize = 128;
pub const MAX_SAVED_VIEW_EXPR_BYTES: usize = 4096;

// 1-byte key prefix tags inside `RulesLedger`.
const KEY_RULE_DEF: u8 = b'D';
const KEY_RULE_FENCE: u8 = b'F';
const KEY_CONDITION_STATE: u8 = b'C';
const KEY_SAVED_VIEW: u8 = b'V';

// ------------------------------------------------------------------------------------------------
// Closed Rule & Condition Enums
// ------------------------------------------------------------------------------------------------

/// Closed rule kind (`Recording` vs `Alert`, `C07-6`, `D7.2-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RuleKind {
    Recording = 1,
    Alert = 2,
}

impl RuleKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<RuleKind> {
        match code {
            1 => Some(RuleKind::Recording),
            2 => Some(RuleKind::Alert),
            _ => None,
        }
    }
}

/// Closed alert/condition evaluation state including explicit `Unknown` and `Error` (`Task 4.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ConditionStatus {
    Inactive = 0,
    Pending = 1,
    Firing = 2,
    Recovering = 3,
    Unknown = 4,
    Error = 5,
}

impl ConditionStatus {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<ConditionStatus> {
        match code {
            0 => Some(ConditionStatus::Inactive),
            1 => Some(ConditionStatus::Pending),
            2 => Some(ConditionStatus::Firing),
            3 => Some(ConditionStatus::Recovering),
            4 => Some(ConditionStatus::Unknown),
            5 => Some(ConditionStatus::Error),
            _ => None,
        }
    }
}

/// Closed outbox intent kind produced atomically by a fenced rule evaluation (`C07-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RuleIntentKind {
    RecordingEmit = 1,
    ConditionTransition = 2,
}

impl RuleIntentKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<RuleIntentKind> {
        match code {
            1 => Some(RuleIntentKind::RecordingEmit),
            2 => Some(RuleIntentKind::ConditionTransition),
            _ => None,
        }
    }
}

/// Recording or condition outbox intent attached to `Body::CommitRuleEval` (`C07-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOutboxIntent {
    pub intent_id: Id,
    pub delivery_id: Id,
    pub kind: RuleIntentKind,
    pub target_id: Id,
    pub payload_digest: [u8; 32],
    pub payload: Vec<u8>,
}

impl RuleOutboxIntent {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.payload.len() > MAX_RULE_INTENT_PAYLOAD_BYTES {
            return Err(CommandError::Oversized {
                kind: "rule_intent_payload",
                len: self.payload.len(),
                limit: MAX_RULE_INTENT_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        self.validate()?;
        out.extend_from_slice(self.intent_id.as_bytes());
        out.extend_from_slice(self.delivery_id.as_bytes());
        out.push(self.kind.code());
        out.extend_from_slice(self.target_id.as_bytes());
        out.extend_from_slice(&self.payload_digest);
        push_bytes(out, &self.payload);
        Ok(())
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<RuleOutboxIntent, CommandError> {
        let intent_id = read_id(src, pos)?;
        let delivery_id = read_id(src, pos)?;
        let kind = RuleIntentKind::from_code(read_u8(src, pos)?)
            .ok_or(CommandError::InvalidField("rule_intent_kind"))?;
        let target_id = read_id(src, pos)?;
        let payload_digest = read_fixed_32(src, pos)?;
        let payload = read_bytes(
            src,
            pos,
            MAX_RULE_INTENT_PAYLOAD_BYTES,
            "rule_intent_payload",
        )?;
        Ok(RuleOutboxIntent {
            intent_id,
            delivery_id,
            kind,
            target_id,
            payload_digest,
            payload,
        })
    }
}

pub(crate) fn validate_kv_pairs(
    pairs: &[(String, String)],
    limit: usize,
    kind: &'static str,
) -> Result<(), CommandError> {
    if pairs.len() > limit {
        return Err(CommandError::Oversized {
            kind,
            len: pairs.len(),
            limit,
        });
    }
    let mut seen = BTreeSet::new();
    for (k, v) in pairs {
        if k.is_empty() || k.len() > MAX_RULE_KV_KEY_BYTES || !seen.insert(k.as_str()) {
            return Err(CommandError::InvalidField(kind));
        }
        if v.len() > MAX_RULE_KV_VAL_BYTES {
            return Err(CommandError::Oversized {
                kind,
                len: v.len(),
                limit: MAX_RULE_KV_VAL_BYTES,
            });
        }
    }
    Ok(())
}

pub(crate) fn encode_kv_pairs(out: &mut Vec<u8>, pairs: &[(String, String)]) {
    out.extend_from_slice(&(pairs.len() as u16).to_le_bytes());
    for (k, v) in pairs {
        push_str(out, k);
        push_str(out, v);
    }
}

pub(crate) fn decode_kv_pairs(
    src: &[u8],
    pos: &mut usize,
    limit: usize,
    kind: &'static str,
) -> Result<Vec<(String, String)>, CommandError> {
    let n = read_u16(src, pos)? as usize;
    if n > limit {
        return Err(CommandError::Oversized {
            kind,
            len: n,
            limit,
        });
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let k = read_str(src, pos, MAX_RULE_KV_KEY_BYTES, kind)?;
        let v = read_str(src, pos, MAX_RULE_KV_VAL_BYTES, kind)?;
        out.push((k, v));
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------
// 1. RuleDefinition
// ------------------------------------------------------------------------------------------------

/// Per-record rule definition stored in [`RulesLedger`] (`C07-6`, `O108-1`, `D7.2-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDefinition {
    pub org: Id,
    pub project: Id,
    pub rule_id: Id,
    pub rule_version: u64,
    pub kind: RuleKind,
    pub name: String,
    pub profile: String,
    pub expr: String,
    pub interval_ns: i64,
    pub for_duration_ns: i64,
    pub keep_firing_for_ns: i64,
    /// Must always be `false` for `RuleKind::Alert` (`D7.2-12`).
    pub allow_partial: bool,
    pub enabled: bool,
    pub labels: Vec<(String, String)>,
    pub annotations: Vec<(String, String)>,
    pub version: u64,
}

impl RuleDefinition {
    pub fn key_bytes(org: Id, project: Id, rule_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_RULE_DEF);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(rule_id.as_bytes());
        k
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_spec(
        kind: RuleKind,
        name: &str,
        profile: &str,
        expr: &str,
        interval_ns: i64,
        for_duration_ns: i64,
        keep_firing_for_ns: i64,
        allow_partial: bool,
        labels: &[(String, String)],
        annotations: &[(String, String)],
    ) -> Result<(), CommandError> {
        if name.trim().is_empty() || name.len() > MAX_RULE_NAME_BYTES {
            return Err(CommandError::InvalidField("rule_name"));
        }
        if profile.trim().is_empty() || profile.len() > MAX_RULE_PROFILE_BYTES {
            return Err(CommandError::InvalidField("rule_profile"));
        }
        if expr.trim().is_empty() || expr.len() > MAX_RULE_EXPR_BYTES {
            return Err(CommandError::InvalidField("rule_expr"));
        }
        if interval_ns <= 0 {
            return Err(CommandError::InvalidField("rule_interval_ns"));
        }
        if for_duration_ns < 0 || keep_firing_for_ns < 0 {
            return Err(CommandError::InvalidField("rule_duration_ns"));
        }
        if kind == RuleKind::Alert && allow_partial {
            return Err(CommandError::InvalidField("alert_allow_partial_forbidden"));
        }
        validate_kv_pairs(labels, MAX_RULE_LABELS, "rule_labels")?;
        validate_kv_pairs(annotations, MAX_RULE_ANNOTATIONS, "rule_annotations")?;
        // Compute exact encoded `RuleDefinition` byte length to guarantee every validated
        // `UpsertRule` fits within `MAX_RULE_DEF_ENCODED_BYTES <= RulesLedger::MAX_VALUE_BYTES`
        // and `MAX_CONTROL_ENTRY_BYTES`.
        let kv_encoded_len = |pairs: &[(String, String)]| -> usize {
            pairs.iter().fold(2usize, |acc, (k, v)| {
                acc.saturating_add(4)
                    .saturating_add(k.len())
                    .saturating_add(v.len())
            })
        };
        let encoded_len = (16 + 16 + 16 + 8 + 1 + 8 + 8 + 8 + 1 + 1 + 8)
            + (2 + name.len())
            + (2 + profile.len())
            + (2 + expr.len())
            + kv_encoded_len(labels)
            + kv_encoded_len(annotations);
        if encoded_len > MAX_RULE_DEF_ENCODED_BYTES {
            return Err(CommandError::Oversized {
                kind: "rule_definition",
                len: encoded_len,
                limit: MAX_RULE_DEF_ENCODED_BYTES,
            });
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.name.len() + self.expr.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.rule_id.as_bytes());
        out.extend_from_slice(&self.rule_version.to_le_bytes());
        out.push(self.kind.code());
        push_str(&mut out, &self.name);
        push_str(&mut out, &self.profile);
        push_str(&mut out, &self.expr);
        out.extend_from_slice(&self.interval_ns.to_le_bytes());
        out.extend_from_slice(&self.for_duration_ns.to_le_bytes());
        out.extend_from_slice(&self.keep_firing_for_ns.to_le_bytes());
        out.push(u8::from(self.allow_partial));
        out.push(u8::from(self.enabled));
        encode_kv_pairs(&mut out, &self.labels);
        encode_kv_pairs(&mut out, &self.annotations);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<RuleDefinition, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let rule_id = read_id(src, &mut pos)?;
        let rule_version = read_u64(src, &mut pos)?;
        let kind = RuleKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("rule_kind"))?;
        let name = read_str(src, &mut pos, MAX_RULE_NAME_BYTES, "rule_name")?;
        let profile = read_str(src, &mut pos, MAX_RULE_PROFILE_BYTES, "rule_profile")?;
        let expr = read_str(src, &mut pos, MAX_RULE_EXPR_BYTES, "rule_expr")?;
        let interval_ns = read_i64(src, &mut pos)?;
        let for_duration_ns = read_i64(src, &mut pos)?;
        let keep_firing_for_ns = read_i64(src, &mut pos)?;
        let allow_partial = read_bool(src, &mut pos)?;
        let enabled = read_bool(src, &mut pos)?;
        let labels = decode_kv_pairs(src, &mut pos, MAX_RULE_LABELS, "rule_labels")?;
        let annotations = decode_kv_pairs(src, &mut pos, MAX_RULE_ANNOTATIONS, "rule_annotations")?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(RuleDefinition {
            org,
            project,
            rule_id,
            rule_version,
            kind,
            name,
            profile,
            expr,
            interval_ns,
            for_duration_ns,
            keep_firing_for_ns,
            allow_partial,
            enabled,
            labels,
            annotations,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 2. RuleEvalFence `(rule, version, at)` (`C07-6`, `O108-1`)
// ------------------------------------------------------------------------------------------------

/// Per-evaluation fence keyed by `(org, project, rule_id, rule_version, eval_at_ns)` ensuring only
/// the first committed payload at `(rule, version, at)` produces effects (`C07-6`, `O108-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleEvalFence {
    pub org: Id,
    pub project: Id,
    pub rule_id: Id,
    pub rule_version: u64,
    pub eval_at_ns: i64,
    pub leader_epoch: u64,
    pub payload_digest: [u8; 32],
    pub committed_at_ns: i64,
    pub status: ConditionStatus,
    pub emitted_intents: u16,
    pub version: u64,
}

impl RuleEvalFence {
    pub fn key_bytes(
        org: Id,
        project: Id,
        rule_id: Id,
        rule_version: u64,
        eval_at_ns: i64,
    ) -> Vec<u8> {
        let mut k = Vec::with_capacity(65);
        k.push(KEY_RULE_FENCE);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(rule_id.as_bytes());
        k.extend_from_slice(&rule_version.to_be_bytes());
        k.extend_from_slice(&eval_at_ns.to_be_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(123);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.rule_id.as_bytes());
        out.extend_from_slice(&self.rule_version.to_le_bytes());
        out.extend_from_slice(&self.eval_at_ns.to_le_bytes());
        out.extend_from_slice(&self.leader_epoch.to_le_bytes());
        out.extend_from_slice(&self.payload_digest);
        out.extend_from_slice(&self.committed_at_ns.to_le_bytes());
        out.push(self.status.code());
        out.extend_from_slice(&self.emitted_intents.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<RuleEvalFence, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let rule_id = read_id(src, &mut pos)?;
        let rule_version = read_u64(src, &mut pos)?;
        let eval_at_ns = read_i64(src, &mut pos)?;
        let leader_epoch = read_u64(src, &mut pos)?;
        let payload_digest = read_fixed_32(src, &mut pos)?;
        let committed_at_ns = read_i64(src, &mut pos)?;
        let status = ConditionStatus::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("condition_status"))?;
        let emitted_intents = read_u16(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(RuleEvalFence {
            org,
            project,
            rule_id,
            rule_version,
            eval_at_ns,
            leader_epoch,
            payload_digest,
            committed_at_ns,
            status,
            emitted_intents,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 3. ConditionState (<= 8 MiB per project, `O37-1`)
// ------------------------------------------------------------------------------------------------

/// Per-rule alert/condition state stored independently from other rules (`O108-1`, `O37-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionState {
    pub org: Id,
    pub project: Id,
    pub rule_id: Id,
    pub rule_version: u64,
    /// Highest committed scheduler leader epoch for this rule (`C07-6` leader fencing).
    pub leader_epoch: u64,
    pub status: ConditionStatus,
    pub since_ns: i64,
    pub last_eval_at_ns: i64,
    pub active_series_count: u32,
    /// Opaque compact condition-state payload (bounded per record and <= 8 MiB per project).
    pub payload: Vec<u8>,
    pub version: u64,
}

impl ConditionState {
    /// Exact fixed encoded byte overhead of `ConditionState` excluding `payload.len()`.
    pub const FIXED_OVERHEAD_BYTES: usize = 97;

    pub fn key_bytes(org: Id, project: Id, rule_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_CONDITION_STATE);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(rule_id.as_bytes());
        k
    }

    /// Exact byte size accounted against the `<= 8 MiB` per-project condition-state cap (`O37-1`).
    pub fn accounted_bytes(&self) -> usize {
        // Exact encoded size (93 B fixed fields + 4 B payload length prefix + payload bytes).
        Self::FIXED_OVERHEAD_BYTES.saturating_add(self.payload.len())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.accounted_bytes());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.rule_id.as_bytes());
        out.extend_from_slice(&self.rule_version.to_le_bytes());
        out.extend_from_slice(&self.leader_epoch.to_le_bytes());
        out.push(self.status.code());
        out.extend_from_slice(&self.since_ns.to_le_bytes());
        out.extend_from_slice(&self.last_eval_at_ns.to_le_bytes());
        out.extend_from_slice(&self.active_series_count.to_le_bytes());
        push_bytes(&mut out, &self.payload);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ConditionState, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let rule_id = read_id(src, &mut pos)?;
        let rule_version = read_u64(src, &mut pos)?;
        let leader_epoch = read_u64(src, &mut pos)?;
        let status = ConditionStatus::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("condition_status"))?;
        let since_ns = read_i64(src, &mut pos)?;
        let last_eval_at_ns = read_i64(src, &mut pos)?;
        let active_series_count = read_u32(src, &mut pos)?;
        let payload = read_bytes(
            src,
            &mut pos,
            MAX_CONDITION_STATE_PAYLOAD_BYTES,
            "condition_state_payload",
        )?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ConditionState {
            org,
            project,
            rule_id,
            rule_version,
            leader_epoch,
            status,
            since_ns,
            last_eval_at_ns,
            active_series_count,
            payload,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 4. SavedViewRecord
// ------------------------------------------------------------------------------------------------

/// Per-record saved query/explore view (`plan4` Task 4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedViewRecord {
    pub org: Id,
    pub project: Id,
    pub view_id: Id,
    pub name: String,
    pub profile: String,
    pub query_expr: String,
    pub owner: Id,
    pub shared: bool,
    pub updated_at_ns: i64,
    pub version: u64,
}

impl SavedViewRecord {
    pub fn key_bytes(org: Id, project: Id, view_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_SAVED_VIEW);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(view_id.as_bytes());
        k
    }

    pub fn validate_spec(name: &str, profile: &str, query_expr: &str) -> Result<(), CommandError> {
        if name.trim().is_empty() || name.len() > MAX_SAVED_VIEW_NAME_BYTES {
            return Err(CommandError::InvalidField("saved_view_name"));
        }
        if profile.trim().is_empty() || profile.len() > MAX_RULE_PROFILE_BYTES {
            return Err(CommandError::InvalidField("saved_view_profile"));
        }
        if query_expr.trim().is_empty() || query_expr.len() > MAX_SAVED_VIEW_EXPR_BYTES {
            return Err(CommandError::InvalidField("saved_view_expr"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(96 + self.name.len() + self.profile.len() + self.query_expr.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.view_id.as_bytes());
        push_str(&mut out, &self.name);
        push_str(&mut out, &self.profile);
        push_str(&mut out, &self.query_expr);
        out.extend_from_slice(self.owner.as_bytes());
        out.push(u8::from(self.shared));
        out.extend_from_slice(&self.updated_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<SavedViewRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let view_id = read_id(src, &mut pos)?;
        let name = read_str(src, &mut pos, MAX_SAVED_VIEW_NAME_BYTES, "saved_view_name")?;
        let profile = read_str(src, &mut pos, MAX_RULE_PROFILE_BYTES, "saved_view_profile")?;
        let query_expr = read_str(src, &mut pos, MAX_SAVED_VIEW_EXPR_BYTES, "saved_view_expr")?;
        let owner = read_id(src, &mut pos)?;
        let shared = read_bool(src, &mut pos)?;
        let updated_at_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(SavedViewRecord {
            org,
            project,
            view_id,
            name,
            profile,
            query_expr,
            owner,
            shared,
            updated_at_ns,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// RulesLedger (`TableKind::Rules = 21`)
// ------------------------------------------------------------------------------------------------

/// Per-record control ledger table for Phase 4 rules, evaluation fences, condition states, and
/// saved views (`C07-6`, `O108-1`, `O85-2`, `O37-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RulesLedger {
    rules: BTreeMap<(Id, Id, Id), RuleDefinition>,
    fences: BTreeMap<(Id, Id, Id, u64, i64), RuleEvalFence>,
    conditions: BTreeMap<(Id, Id, Id), ConditionState>,
    saved_views: BTreeMap<(Id, Id, Id), SavedViewRecord>,
    /// O(1) per-project accounted bytes of live `ConditionState` records (`O37-1`).
    project_condition_bytes: BTreeMap<(Id, Id), usize>,
    bytes_written: u64,
    touched_keys: usize,
    records_decoded: u64,
}

impl RulesLedger {
    pub fn rule(&self, org: Id, project: Id, rule_id: Id) -> Option<&RuleDefinition> {
        self.rules.get(&(org, project, rule_id))
    }

    pub fn rule_version(&self, org: Id, project: Id, rule_id: Id) -> u64 {
        self.rules
            .get(&(org, project, rule_id))
            .map_or(0, |r| r.version)
    }

    pub fn rules(&self) -> &BTreeMap<(Id, Id, Id), RuleDefinition> {
        &self.rules
    }

    pub fn fence(
        &self,
        org: Id,
        project: Id,
        rule_id: Id,
        rule_version: u64,
        eval_at_ns: i64,
    ) -> Option<&RuleEvalFence> {
        self.fences
            .get(&(org, project, rule_id, rule_version, eval_at_ns))
    }

    pub fn fence_version(
        &self,
        org: Id,
        project: Id,
        rule_id: Id,
        rule_version: u64,
        eval_at_ns: i64,
    ) -> u64 {
        self.fences
            .get(&(org, project, rule_id, rule_version, eval_at_ns))
            .map_or(0, |r| r.version)
    }

    pub fn fences(&self) -> &BTreeMap<(Id, Id, Id, u64, i64), RuleEvalFence> {
        &self.fences
    }

    pub fn condition(&self, org: Id, project: Id, rule_id: Id) -> Option<&ConditionState> {
        self.conditions.get(&(org, project, rule_id))
    }

    pub fn condition_version(&self, org: Id, project: Id, rule_id: Id) -> u64 {
        self.conditions
            .get(&(org, project, rule_id))
            .map_or(0, |r| r.version)
    }

    pub fn conditions(&self) -> &BTreeMap<(Id, Id, Id), ConditionState> {
        &self.conditions
    }

    pub fn saved_view(&self, org: Id, project: Id, view_id: Id) -> Option<&SavedViewRecord> {
        self.saved_views.get(&(org, project, view_id))
    }

    pub fn saved_view_version(&self, org: Id, project: Id, view_id: Id) -> u64 {
        self.saved_views
            .get(&(org, project, view_id))
            .map_or(0, |r| r.version)
    }

    pub fn saved_views(&self) -> &BTreeMap<(Id, Id, Id), SavedViewRecord> {
        &self.saved_views
    }

    /// Current total accounted `ConditionState` bytes for `(org, project)` in O(1) (`O37-1`).
    pub fn project_condition_state_bytes(&self, org: Id, project: Id) -> usize {
        self.project_condition_bytes
            .get(&(org, project))
            .copied()
            .unwrap_or(0)
    }

    /// Checks in O(1) whether replacing `(org, project, rule_id)`'s `ConditionState` with
    /// `new_state` fits within the `<= 8 MiB` per-project ceiling (`O37-1`).
    pub fn can_fit_condition_state(&self, new_state: &ConditionState) -> bool {
        let cur_total = self.project_condition_state_bytes(new_state.org, new_state.project);
        let old_bytes = self
            .conditions
            .get(&(new_state.org, new_state.project, new_state.rule_id))
            .map_or(0, ConditionState::accounted_bytes);
        let next_total = cur_total
            .saturating_sub(old_bytes)
            .saturating_add(new_state.accounted_bytes());
        next_total <= MAX_PROJECT_CONDITION_STATE_BYTES
    }

    /// Cumulative number of individual rows decoded into this table via [`Self::load_row`].
    pub fn records_decoded(&self) -> u64 {
        self.records_decoded
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put_rule(&mut self, rec: RuleDefinition) -> (Vec<u8>, Vec<u8>) {
        let k = RuleDefinition::key_bytes(rec.org, rec.project, rec.rule_id);
        let v = rec.encode();
        self.rules.insert((rec.org, rec.project, rec.rule_id), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn delete_rule(&mut self, org: Id, project: Id, rule_id: Id) -> Vec<Vec<u8>> {
        let mut deleted = Vec::new();
        if self.rules.remove(&(org, project, rule_id)).is_some() {
            let k = RuleDefinition::key_bytes(org, project, rule_id);
            self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
            self.touched_keys += 1;
            deleted.push(k);
        }
        if let Some(old_cond) = self.conditions.remove(&(org, project, rule_id)) {
            self.sub_project_condition_bytes(org, project, old_cond.accounted_bytes());
            let ck = ConditionState::key_bytes(org, project, rule_id);
            self.bytes_written = self.bytes_written.saturating_add(ck.len() as u64);
            self.touched_keys += 1;
            deleted.push(ck);
        }
        let fence_keys: Vec<(Id, Id, Id, u64, i64)> = self
            .fences
            .range(
                (org, project, rule_id, 0, i64::MIN)..=(org, project, rule_id, u64::MAX, i64::MAX),
            )
            .map(|(&k, _)| k)
            .collect();
        for fk in fence_keys {
            if self.fences.remove(&fk).is_some() {
                let raw = RuleEvalFence::key_bytes(fk.0, fk.1, fk.2, fk.3, fk.4);
                self.bytes_written = self.bytes_written.saturating_add(raw.len() as u64);
                self.touched_keys += 1;
                deleted.push(raw);
            }
        }
        deleted
    }

    pub(crate) fn put_fence(&mut self, rec: RuleEvalFence) -> (Vec<u8>, Vec<u8>) {
        let k = RuleEvalFence::key_bytes(
            rec.org,
            rec.project,
            rec.rule_id,
            rec.rule_version,
            rec.eval_at_ns,
        );
        let v = rec.encode();
        self.fences.insert(
            (
                rec.org,
                rec.project,
                rec.rule_id,
                rec.rule_version,
                rec.eval_at_ns,
            ),
            rec,
        );
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn put_condition(&mut self, rec: ConditionState) -> (Vec<u8>, Vec<u8>) {
        let k = ConditionState::key_bytes(rec.org, rec.project, rec.rule_id);
        let v = rec.encode();
        let new_bytes = rec.accounted_bytes();
        let key = (rec.org, rec.project, rec.rule_id);
        let old_bytes = self
            .conditions
            .get(&key)
            .map_or(0, ConditionState::accounted_bytes);
        self.sub_project_condition_bytes(rec.org, rec.project, old_bytes);
        self.add_project_condition_bytes(rec.org, rec.project, new_bytes);
        self.conditions.insert(key, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn put_saved_view(&mut self, rec: SavedViewRecord) -> (Vec<u8>, Vec<u8>) {
        let k = SavedViewRecord::key_bytes(rec.org, rec.project, rec.view_id);
        let v = rec.encode();
        self.saved_views
            .insert((rec.org, rec.project, rec.view_id), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn delete_saved_view(
        &mut self,
        org: Id,
        project: Id,
        view_id: Id,
    ) -> Option<Vec<u8>> {
        self.saved_views.remove(&(org, project, view_id))?;
        let k = SavedViewRecord::key_bytes(org, project, view_id);
        self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
        self.touched_keys += 1;
        Some(k)
    }

    fn add_project_condition_bytes(&mut self, org: Id, project: Id, add: usize) {
        if add == 0 {
            return;
        }
        let e = self
            .project_condition_bytes
            .entry((org, project))
            .or_insert(0);
        *e = e.saturating_add(add);
    }

    fn sub_project_condition_bytes(&mut self, org: Id, project: Id, sub: usize) {
        if sub == 0 {
            return;
        }
        if let Some(e) = self.project_condition_bytes.get_mut(&(org, project)) {
            *e = e.saturating_sub(sub);
            if *e == 0 {
                self.project_condition_bytes.remove(&(org, project));
            }
        }
    }

    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &BTreeSet<Id>,
        erased_projects: &BTreeSet<(Id, Id)>,
    ) -> usize {
        let mut removed = 0usize;
        let keep = |org: Id, project: Id| {
            !erased_orgs.contains(&org) && !erased_projects.contains(&(org, project))
        };

        let b = self.rules.len();
        self.rules.retain(|&(o, p, _), _| keep(o, p));
        removed += b - self.rules.len();

        let b = self.fences.len();
        self.fences.retain(|&(o, p, _, _, _), _| keep(o, p));
        removed += b - self.fences.len();

        let b = self.conditions.len();
        self.conditions.retain(|&(o, p, _), _| keep(o, p));
        removed += b - self.conditions.len();

        let b = self.saved_views.len();
        self.saved_views.retain(|&(o, p, _), _| keep(o, p));
        removed += b - self.saved_views.len();

        self.project_condition_bytes.retain(|&(o, p), _| keep(o, p));
        removed
    }

    /// Returns all live rows in canonical sorted key order for snapshots and persistence.
    pub fn iter_rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::with_capacity(self.record_count());
        for rec in self.rules.values() {
            rows.push((
                RuleDefinition::key_bytes(rec.org, rec.project, rec.rule_id),
                rec.encode(),
            ));
        }
        for rec in self.fences.values() {
            rows.push((
                RuleEvalFence::key_bytes(
                    rec.org,
                    rec.project,
                    rec.rule_id,
                    rec.rule_version,
                    rec.eval_at_ns,
                ),
                rec.encode(),
            ));
        }
        for rec in self.conditions.values() {
            rows.push((
                ConditionState::key_bytes(rec.org, rec.project, rec.rule_id),
                rec.encode(),
            ));
        }
        for rec in self.saved_views.values() {
            rows.push((
                SavedViewRecord::key_bytes(rec.org, rec.project, rec.view_id),
                rec.encode(),
            ));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    /// Decodes and inserts a single persisted row, incrementing [`Self::records_decoded`].
    pub fn load_row(&mut self, k: &[u8], v: &[u8]) -> Result<(), CommandError> {
        if v.len() > Self::MAX_VALUE_BYTES {
            return Err(CommandError::Oversized {
                kind: "rules_value",
                len: v.len(),
                limit: Self::MAX_VALUE_BYTES,
            });
        }
        let Some(&tag) = k.first() else {
            return Err(CommandError::InvalidField("empty rules key"));
        };
        match tag {
            KEY_RULE_DEF => {
                let rec = RuleDefinition::decode(v)?;
                if k != RuleDefinition::key_bytes(rec.org, rec.project, rec.rule_id).as_slice() {
                    return Err(CommandError::InvalidField("rule_def key mismatch"));
                }
                self.rules.insert((rec.org, rec.project, rec.rule_id), rec);
            }
            KEY_RULE_FENCE => {
                let rec = RuleEvalFence::decode(v)?;
                if k != RuleEvalFence::key_bytes(
                    rec.org,
                    rec.project,
                    rec.rule_id,
                    rec.rule_version,
                    rec.eval_at_ns,
                )
                .as_slice()
                {
                    return Err(CommandError::InvalidField("rule_fence key mismatch"));
                }
                self.fences.insert(
                    (
                        rec.org,
                        rec.project,
                        rec.rule_id,
                        rec.rule_version,
                        rec.eval_at_ns,
                    ),
                    rec,
                );
            }
            KEY_CONDITION_STATE => {
                let rec = ConditionState::decode(v)?;
                if k != ConditionState::key_bytes(rec.org, rec.project, rec.rule_id).as_slice() {
                    return Err(CommandError::InvalidField("condition_state key mismatch"));
                }
                let key = (rec.org, rec.project, rec.rule_id);
                let old_bytes = self
                    .conditions
                    .get(&key)
                    .map_or(0, ConditionState::accounted_bytes);
                let new_bytes = rec.accounted_bytes();
                self.sub_project_condition_bytes(rec.org, rec.project, old_bytes);
                self.add_project_condition_bytes(rec.org, rec.project, new_bytes);
                self.conditions.insert(key, rec);
            }
            KEY_SAVED_VIEW => {
                let rec = SavedViewRecord::decode(v)?;
                if k != SavedViewRecord::key_bytes(rec.org, rec.project, rec.view_id).as_slice() {
                    return Err(CommandError::InvalidField("saved_view key mismatch"));
                }
                self.saved_views
                    .insert((rec.org, rec.project, rec.view_id), rec);
            }
            _ => return Err(CommandError::InvalidField("unknown rules key tag")),
        }
        self.records_decoded = self.records_decoded.saturating_add(1);
        Ok(())
    }
}

impl LedgerTable for RulesLedger {
    const NAME: &'static str = "rules_ledger";
    const MAX_KEY_BYTES: usize = 80;
    const MAX_VALUE_BYTES: usize = 15 * 1024;

    fn record_count(&self) -> usize {
        self.rules.len() + self.fences.len() + self.conditions.len() + self.saved_views.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        let rows = self.iter_rows();
        h.update((rows.len() as u64).to_le_bytes());
        for (k, v) in rows {
            h.update((k.len() as u16).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
