// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Notification urgency policy, recipient-zone 09:00 digest scheduler, leader-fenced durable
//! outbox core, event webhook feed, and owned TLS/SSRF-pinned SMTP, Telegram, and HMAC-SHA256
//! signed webhook providers (`C05-7`, `C08-2`, `C08-3`, `C08-4`, `D7.2-5`, `D11-3`, `D11-4`,
//! `D11-6`, `O30-1`, `O36-1`, `O85-2`, `O93-1`, `O110-9`, `R13-1`, `R14-1`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use ring::hmac;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sp_auth::egress::{EgressPolicy, ValidatedUrl};
use sp_model::Id;
use sp_model::timezone::{LocalResolution, Zone};
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::incidents::{ConditionState, ImpactSeverity};
use crate::{
    WorkflowError, WorkflowResult, deterministic_id, hex_decode, hex_encode, sha256_parts,
};

// ---------------------------------------------------------------------------
// Policy Constants (C08-3, D11-3, D11-4, C08-4)

/// Default error aggregation window (`C08-3`, `D11-3`): 5 minutes.
pub const ERROR_WINDOW_NS: i64 = 5 * 60 * 1_000_000_000;
/// Default minimum error rate in basis points (`D11-3`): 5% = 500 bps.
pub const DEFAULT_RATE_BPS: u32 = 500;
/// Default minimum total operations denominator (`D11-3`): 20 ops.
pub const DEFAULT_MIN_OPERATIONS: u64 = 20;
/// Default minimum deduplicated error occurrences (`D11-3`): 5 occurrences.
pub const DEFAULT_MIN_OCCURRENCES: u64 = 5;
/// Default first reminder interval while unacknowledged (`C08-3`, `D11-4`): 15 minutes.
pub const DEFAULT_FIRST_REMINDER_NS: i64 = 15 * 60 * 1_000_000_000;
/// Default subsequent reminder interval while unacknowledged (`C08-3`, `D11-4`): 1 hour.
pub const DEFAULT_REMINDER_EVERY_NS: i64 = 60 * 60 * 1_000_000_000;
/// Default maximum retry attempts per delivery (`C08-4`): 12 attempts.
pub const MAX_RETRY_ATTEMPTS: u32 = 12;
/// Maximum retry budget window from first eligibility (`C08-4`): 24 hours.
pub const MAX_RETRY_WINDOW_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
/// Minimum retry backoff (`C08-4`): 1 second.
pub const MIN_RETRY_BACKOFF_NS: i64 = 1_000_000_000;
/// Maximum retry backoff (`C08-4`): 15 minutes.
pub const MAX_RETRY_BACKOFF_NS: i64 = 15 * 60 * 1_000_000_000;
/// Webhook replay freshness window (`C08-4`): 5 minutes (300 seconds).
pub const WEBHOOK_REPLAY_WINDOW_SECS: i64 = 300;
/// Default claim lease TTL: 2 minutes.
pub const DEFAULT_LEASE_TTL_NS: i64 = 2 * 60 * 1_000_000_000;
/// Maximum claim batch size.
pub const MAX_CLAIM_BATCH: usize = 64;

/// Webhook signature header names (exact wire contract).
pub const HEADER_SIGNATURE: &str = "Soundpost-Signature";
pub const HEADER_TIMESTAMP: &str = "Soundpost-Timestamp";
pub const HEADER_DELIVERY_ID: &str = "Soundpost-Delivery-ID";
pub const HEADER_RECEIPT_ID: &str = "Soundpost-Receipt-ID";

// ---------------------------------------------------------------------------
// Urgency & Notification Policy Reducer (C08-3, D11-3, D11-4, R13-1, R14-1)

/// Configuration for the default urgency and reminder policy (`C08-3`, `D11-3`, `D11-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPolicyConfig {
    pub window_ns: i64,
    pub min_operations: u64,
    pub min_occurrences: u64,
    pub rate_bps: u32,
    pub critical_codes: BTreeSet<String>,
    pub first_reminder_ns: i64,
    pub reminder_every_ns: i64,
    pub default_zone: String,
}

impl Default for NotificationPolicyConfig {
    fn default() -> Self {
        Self {
            window_ns: ERROR_WINDOW_NS,
            min_operations: DEFAULT_MIN_OPERATIONS,
            min_occurrences: DEFAULT_MIN_OCCURRENCES,
            rate_bps: DEFAULT_RATE_BPS,
            critical_codes: BTreeSet::new(),
            first_reminder_ns: DEFAULT_FIRST_REMINDER_NS,
            reminder_every_ns: DEFAULT_REMINDER_EVERY_NS,
            default_zone: "UTC".to_owned(),
        }
    }
}

impl NotificationPolicyConfig {
    pub fn validate(&self) -> WorkflowResult<()> {
        if self.window_ns <= 0
            || self.min_operations == 0
            || self.min_occurrences == 0
            || self.rate_bps == 0
            || self.rate_bps > 10_000
            || self.first_reminder_ns <= 0
            || self.reminder_every_ns <= 0
        {
            return Err(WorkflowError::Invalid("notify_policy_config_invalid"));
        }
        Zone::load(&self.default_zone)
            .map_err(|_| WorkflowError::Invalid("notify_policy_invalid_zone"))?;
        Ok(())
    }
}

/// Urgency tier derived by the default policy (`D11-3`, `R13-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrgencyTier {
    None,
    /// Shared queue / daily 09:00 digest (e.g., missing denominator -> count-based queue entry).
    QueueDigest,
    /// Immediate interruption.
    Urgent,
}

/// Basis explaining why an urgency tier was assigned (`D11-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrgencyBasis {
    None,
    CriticalCode,
    RateThreshold,
    QualifyingRegression,
    /// Denominator absent: count-based queue entry, NEVER a synthetic percentage (`D11-3`).
    MissingDenominatorCountOnly,
    BelowThresholdQueue,
}

/// Deduplicated occurrence observation inside a 5-minute error window (`C08-3`, `D11-3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorWindowEvidence {
    pub window_start_ns: i64,
    pub deduplicated_occurrence_ids: BTreeSet<String>,
    /// `None` when denominator telemetry is absent -> yields count-based queue entry (`D11-3`).
    pub total_operations: Option<u64>,
    pub error_codes: BTreeSet<String>,
    pub qualifying_regression: bool,
}

/// Result of evaluating default urgency over a 5-minute window (`C08-3`, `D11-3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrgencyEvaluation {
    pub tier: UrgencyTier,
    pub basis: UrgencyBasis,
    pub occurrence_count: u64,
    pub computed_rate_bps: Option<u32>,
}

/// Evaluates the exact default urgency policy over a 5-minute window (`C08-3`, `D11-3`, `R13-1`).
pub fn evaluate_error_urgency(
    cfg: &NotificationPolicyConfig,
    ev: &ErrorWindowEvidence,
) -> UrgencyEvaluation {
    let count = ev.deduplicated_occurrence_ids.len() as u64;
    if count == 0 {
        return UrgencyEvaluation {
            tier: UrgencyTier::None,
            basis: UrgencyBasis::None,
            occurrence_count: 0,
            computed_rate_bps: None,
        };
    }

    // 1. Critical error code -> immediately Urgent.
    if ev
        .error_codes
        .iter()
        .any(|c| cfg.critical_codes.contains(c))
    {
        return UrgencyEvaluation {
            tier: UrgencyTier::Urgent,
            basis: UrgencyBasis::CriticalCode,
            occurrence_count: count,
            computed_rate_bps: compute_rate_bps(count, ev.total_operations),
        };
    }

    // 2. Qualifying regression -> immediately Urgent.
    if ev.qualifying_regression {
        return UrgencyEvaluation {
            tier: UrgencyTier::Urgent,
            basis: UrgencyBasis::QualifyingRegression,
            occurrence_count: count,
            computed_rate_bps: compute_rate_bps(count, ev.total_operations),
        };
    }

    // 3. Rate >= 5% (500 bps) with >= 20 operations and >= 5 deduplicated occurrences.
    match ev.total_operations {
        None => {
            // D11-3: missing denominator yields a count-based queue entry, NEVER a percentage.
            UrgencyEvaluation {
                tier: UrgencyTier::QueueDigest,
                basis: UrgencyBasis::MissingDenominatorCountOnly,
                occurrence_count: count,
                computed_rate_bps: None,
            }
        }
        Some(ops) => {
            let rate = compute_rate_bps(count, Some(ops));
            if ops >= cfg.min_operations
                && count >= cfg.min_occurrences
                && rate.is_some_and(|bps| bps >= cfg.rate_bps)
            {
                UrgencyEvaluation {
                    tier: UrgencyTier::Urgent,
                    basis: UrgencyBasis::RateThreshold,
                    occurrence_count: count,
                    computed_rate_bps: rate,
                }
            } else {
                UrgencyEvaluation {
                    tier: UrgencyTier::QueueDigest,
                    basis: UrgencyBasis::BelowThresholdQueue,
                    occurrence_count: count,
                    computed_rate_bps: rate,
                }
            }
        }
    }
}

fn compute_rate_bps(count: u64, ops: Option<u64>) -> Option<u32> {
    let ops = ops?;
    if ops == 0 {
        return None;
    }
    let bps = (u128::from(count) * 10_000u128) / u128::from(ops);
    Some(bps.min(10_000) as u32)
}

/// Computes the next `09:00:00` local wall-clock timestamp (in Unix nanoseconds) strictly after
/// `after_ns` in the recipient's pinned IANA timezone (`C08-3`, `O68-1`).
///
/// Uses `sp_model::timezone::Zone` exclusively (never host zoneinfo).
pub fn next_digest_ns(after_ns: i64, zone_name: &str) -> WorkflowResult<i64> {
    if after_ns <= 0 {
        return Err(WorkflowError::Invalid("digest_invalid_time"));
    }
    let zone =
        Zone::load(zone_name).map_err(|_| WorkflowError::Invalid("digest_unknown_timezone"))?;
    let after_secs = after_ns.div_euclid(1_000_000_000);
    let (offset_secs, _, _) = zone.offset_at(after_secs);
    let local_secs = after_secs.saturating_add(i64::from(offset_secs));
    let base_day = local_secs.div_euclid(86_400);

    // Try day-1 through day+3 (covers any DST gap/fold or extreme offset jump).
    for day_num in (base_day - 1..).take(5) {
        let (year, month, day) = civil_from_days(day_num);
        let res = zone
            .resolve_local(year, month, day, 9, 0, 0)
            .map_err(|_| WorkflowError::Invalid("digest_date_resolution_failed"))?;
        let candidate_secs = match res {
            LocalResolution::Unique(ts) => ts,
            LocalResolution::Ambiguous { fold0, .. } => fold0,
            LocalResolution::Gap {
                next_valid_unix_secs,
                ..
            } => next_valid_unix_secs,
        };
        let candidate_ns = candidate_secs.saturating_mul(1_000_000_000);
        if candidate_ns > after_ns {
            return Ok(candidate_ns);
        }
    }
    Err(WorkflowError::Corrupt("digest_schedule_unreachable"))
}

fn civil_from_days(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8)
}

/// Delivery kind within the notification lifecycle (`D11-4`, `D11-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryKind {
    Opening,
    Reminder,
    Escalation,
    Recovery,
    ExpiryUpdate,
    Digest,
    Event,
}

/// Recipient channel type (`D11-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Smtp,
    Telegram,
    Webhook,
    EventWebhook,
}

/// Configured notification destination (`O30-1`: saving requires `org.admin`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub id: String,
    pub org_id: String,
    pub channel: ChannelKind,
    pub target: String,
    pub enabled: bool,
    pub recipient_zone: Option<String>,
    pub subscribed_events: Vec<EventName>,
}

/// Org-admin destination registry enforcing `O30-1`.
#[derive(Clone, Debug, Default)]
pub struct DestinationRegistry {
    destinations: BTreeMap<(String, String), Destination>,
}

impl DestinationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Saves a notification destination (`O30-1`: requires `is_org_admin = true`).
    pub fn save_destination(
        &mut self,
        is_org_admin: bool,
        caller_org_id: &str,
        dest: Destination,
    ) -> WorkflowResult<()> {
        if !is_org_admin {
            return Err(WorkflowError::Forbidden(
                "destination_save_requires_org_admin",
            ));
        }
        if dest.org_id != caller_org_id || dest.id.is_empty() || dest.target.is_empty() {
            return Err(WorkflowError::Invalid("destination_invalid"));
        }
        if let Some(zone) = &dest.recipient_zone {
            Zone::load(zone).map_err(|_| WorkflowError::Invalid("destination_unknown_timezone"))?;
        }
        self.destinations
            .insert((dest.org_id.clone(), dest.id.clone()), dest);
        Ok(())
    }

    pub fn get(&self, org_id: &str, dest_id: &str) -> Option<&Destination> {
        self.destinations
            .get(&(org_id.to_owned(), dest_id.to_owned()))
    }

    pub fn list_org(&self, org_id: &str) -> Vec<&Destination> {
        self.destinations
            .iter()
            .filter(|((o, _), _)| o == org_id)
            .map(|(_, d)| d)
            .collect()
    }
}

/// Policy state for one urgent notification subject tracking opening, reminders, ACK, escalation,
/// recovery, snooze/maintenance suppression, and visible missing-channel failures (`C08-3`, `D11-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPolicyState {
    pub org_id: String,
    pub policy_id: String,
    pub entity_id: String,
    pub version: u64,
    pub impact_revision: u64,
    pub severity: ImpactSeverity,
    pub condition_state: ConditionState,
    pub acked: bool,
    pub acked_severity: Option<ImpactSeverity>,
    pub suppressed_until_ns: Option<i64>,
    pub opening_sent: bool,
    pub recovery_sent: bool,
    pub reminder_count: u32,
    pub next_reminder_ns: Option<i64>,
    pub last_cursor_index: u64,
    pub missing_channel_failures: Vec<String>,
}

impl NotificationPolicyState {
    pub fn new(org_id: &str, policy_id: &str, entity_id: &str) -> Self {
        Self {
            org_id: org_id.to_owned(),
            policy_id: policy_id.to_owned(),
            entity_id: entity_id.to_owned(),
            version: 0,
            impact_revision: 0,
            severity: ImpactSeverity::Minor,
            condition_state: ConditionState::Unknown,
            acked: false,
            acked_severity: None,
            suppressed_until_ns: None,
            opening_sent: false,
            recovery_sent: false,
            reminder_count: 0,
            next_reminder_ns: None,
            last_cursor_index: 0,
            missing_channel_failures: Vec::new(),
        }
    }
}

/// Input event to `decide_notification_policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyInput {
    UrgentOpened {
        impact_revision: u64,
        severity: ImpactSeverity,
        cursor_index: u64,
    },
    ImpactEscalated {
        impact_revision: u64,
        severity: ImpactSeverity,
        cursor_index: u64,
    },
    Acknowledged,
    Recovered {
        impact_revision: u64,
        cursor_index: u64,
    },
    ReminderTick,
    SetSuppression {
        until_ns: i64,
    },
    SuppressionExpired,
}

/// Pure notification policy reducer implementing `C08-3`, `D11-3`, `D11-4`, `D11-5`, `R14-1`:
/// - 1 opening notification
/// - 15m first reminder, then hourly reminders while unacked
/// - ACK suppresses reminders ONLY; worse impact re-notifies despite ACK
/// - 1 recovery update
/// - Missing recipient channels produce visible failure records (never silent no-ops)
pub fn decide_notification_policy(
    current: &NotificationPolicyState,
    cfg: &NotificationPolicyConfig,
    recipients: &[String],
    input: PolicyInput,
    now_ns: i64,
) -> WorkflowResult<(NotificationPolicyState, Vec<OutboxIntent>)> {
    if now_ns <= 0 {
        return Err(WorkflowError::Invalid("notify_invalid_time"));
    }
    let mut next = current.clone();
    let mut intents = Vec::new();
    let suppressed = next.suppressed_until_ns.is_some_and(|until| now_ns < until);

    let mut emit_for_recipients =
        |kind: DeliveryKind, ordinal: u64, impact_rev: u64, st: &mut NotificationPolicyState| {
            if recipients.is_empty() {
                st.missing_channel_failures
                    .push(format!("missing_channel:{kind:?}:rev={impact_rev}"));
                return;
            }
            for recipient in recipients {
                intents.push(OutboxIntent {
                    key: IntentKey {
                        org_id: st.org_id.clone(),
                        policy_id: st.policy_id.clone(),
                        entity_id: st.entity_id.clone(),
                        impact_rev,
                        delivery_kind: kind,
                        recipient: recipient.clone(),
                        ordinal,
                    },
                    payload: serde_json::json!({
                        "entity_id": st.entity_id,
                        "impact_rev": impact_rev,
                        "kind": kind,
                        "severity": st.severity,
                        "ordinal": ordinal,
                    }),
                    eligible_at_ns: now_ns,
                });
            }
        };

    match input {
        PolicyInput::UrgentOpened {
            impact_revision,
            severity,
            cursor_index,
        } => {
            next.impact_revision = impact_revision;
            next.severity = severity;
            next.condition_state = ConditionState::Firing;
            next.last_cursor_index = next.last_cursor_index.max(cursor_index);
            if !next.opening_sent {
                next.opening_sent = true;
                next.recovery_sent = false;
                if !suppressed {
                    emit_for_recipients(DeliveryKind::Opening, 1, impact_revision, &mut next);
                }
                if !next.acked {
                    next.next_reminder_ns = Some(now_ns.saturating_add(cfg.first_reminder_ns));
                }
            }
        }
        PolicyInput::ImpactEscalated {
            impact_revision,
            severity,
            cursor_index,
        } => {
            let baseline = next
                .acked_severity
                .map_or(next.severity, |ack_sev| ack_sev.max(next.severity));
            let worse = severity > baseline;
            next.impact_revision = impact_revision;
            next.severity = severity;
            next.last_cursor_index = next.last_cursor_index.max(cursor_index);
            // D11-4 / R14-1: materially worse impact re-notifies EVEN IF acknowledged.
            if worse && !suppressed {
                emit_for_recipients(DeliveryKind::Escalation, 1, impact_revision, &mut next);
            }
        }
        PolicyInput::Acknowledged => {
            // ACK suppresses reminders ONLY, never failure state or worse-impact escalation.
            next.acked = true;
            next.acked_severity = Some(next.severity);
            next.next_reminder_ns = None;
        }
        PolicyInput::Recovered {
            impact_revision,
            cursor_index,
        } => {
            next.impact_revision = impact_revision;
            next.condition_state = ConditionState::Recovered;
            next.last_cursor_index = next.last_cursor_index.max(cursor_index);
            next.next_reminder_ns = None;
            if next.opening_sent && !next.recovery_sent {
                next.recovery_sent = true;
                if !suppressed {
                    emit_for_recipients(DeliveryKind::Recovery, 1, impact_revision, &mut next);
                }
            }
        }
        PolicyInput::ReminderTick => {
            if next.opening_sent
                && next.condition_state == ConditionState::Firing
                && !next.acked
                && let Some(due) = next.next_reminder_ns
                && now_ns >= due
            {
                next.reminder_count += 1;
                if !suppressed {
                    let ord = u64::from(next.reminder_count);
                    emit_for_recipients(
                        DeliveryKind::Reminder,
                        ord,
                        next.impact_revision,
                        &mut next,
                    );
                }
                next.next_reminder_ns = Some(now_ns.saturating_add(cfg.reminder_every_ns));
            }
        }
        PolicyInput::SetSuppression { until_ns } => {
            next.suppressed_until_ns = Some(until_ns);
        }
        PolicyInput::SuppressionExpired => {
            if let Some(until) = next.suppressed_until_ns
                && now_ns >= until
            {
                next.suppressed_until_ns = None;
                // D11-5: emit at most 1 current-state update on expiry if still firing.
                if next.condition_state == ConditionState::Firing {
                    emit_for_recipients(
                        DeliveryKind::ExpiryUpdate,
                        1,
                        next.impact_revision,
                        &mut next,
                    );
                }
            }
        }
    }

    next.version += 1;
    Ok((next, intents))
}

// ---------------------------------------------------------------------------
// Sans-IO Leader-Fenced Outbox Core (C05-7, C08-2, C08-4, D7.2-5, D11-6, O36-1, O110-9)

/// Stable intent key (`D11-6`):
/// `(org, policy, entity, impact_rev, delivery_kind, recipient, ordinal)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IntentKey {
    pub org_id: String,
    pub policy_id: String,
    pub entity_id: String,
    pub impact_rev: u64,
    pub delivery_kind: DeliveryKind,
    pub recipient: String,
    pub ordinal: u64,
}

impl IntentKey {
    /// Derives the deterministic, stable `delivery_id` for this intent (`C08-2`, `O110-9`).
    pub fn delivery_id(&self) -> Id {
        let kind_byte = [self.delivery_kind as u8];
        let rev_bytes = self.impact_rev.to_be_bytes();
        let ord_bytes = self.ordinal.to_be_bytes();
        deterministic_id(
            b"soundpost.outbox.delivery.v1\0",
            &[
                self.org_id.as_bytes(),
                self.policy_id.as_bytes(),
                self.entity_id.as_bytes(),
                &rev_bytes,
                &kind_byte,
                self.recipient.as_bytes(),
                &ord_bytes,
            ],
        )
    }
}

/// Outbox intent submitted atomically alongside policy state & cursor checkpoint (`C05-7`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxIntent {
    pub key: IntentKey,
    pub payload: serde_json::Value,
    pub eligible_at_ns: i64,
}

/// Leadership lease / fence token gating outbox claim & complete (`C08-2`, `D7.2-5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceLease {
    pub group_id: String,
    pub term: u64,
    pub worker_id: String,
}

/// Phase of a durable delivery record in `OutboxCore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryPhase {
    Pending,
    Claimed,
    Accepted,
    Terminal,
    /// `unknown` stays visible permanently with the exact same `delivery_id` (`C08-2`).
    Unknown,
}

/// Provider delivery attempt outcome (`C08-2`, `O36-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Accepted {
        provider_id: Option<String>,
    },
    Retry {
        code: String,
        retry_after_ns: Option<i64>,
    },
    Terminal {
        code: String,
    },
    Unknown {
        code: String,
    },
}

/// Active claim metadata attached to a claimed delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveClaim {
    pub attempt: u32,
    pub lease: FenceLease,
    pub claimed_at_ns: i64,
    pub lease_expires_ns: i64,
}

/// Immutable history record of one completed attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptHistory {
    pub attempt: u32,
    pub lease_term: u64,
    pub worker_id: String,
    pub completed_at_ns: i64,
    pub outcome: DeliveryOutcome,
}

/// Durable delivery record (`C08-2`, `O85-2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub delivery_id: String,
    pub key: IntentKey,
    pub payload: serde_json::Value,
    pub phase: DeliveryPhase,
    pub first_eligible_ns: i64,
    pub next_eligible_ns: i64,
    pub attempts: u32,
    pub active_claim: Option<ActiveClaim>,
    pub history: Vec<AttemptHistory>,
}

/// Deterministic SHA-256 hash-jittered backoff in `1s..=15m`, honoring `Retry-After` (`C08-4`).
pub fn compute_retry_delay_ns(delivery_id: &str, attempt: u32, retry_after_ns: Option<i64>) -> i64 {
    let shift = attempt.saturating_sub(1).min(12);
    let base = MIN_RETRY_BACKOFF_NS
        .saturating_mul(1i64 << shift)
        .min(MAX_RETRY_BACKOFF_NS);
    let digest = sha256_parts(&[
        b"soundpost.notify.jitter.v1\0",
        delivery_id.as_bytes(),
        &attempt.to_be_bytes(),
    ]);
    let mut hi = [0u8; 8];
    hi.copy_from_slice(&digest[..8]);
    let frac = ((u64::from_be_bytes(hi) >> 11) as f64) / ((1u64 << 53) as f64);
    // Spread within [0.5 * base, base], clamped to [1s, 15m].
    let jittered = ((base as f64) * (0.5 + 0.5 * frac)) as i64;
    let clamped = jittered.clamp(MIN_RETRY_BACKOFF_NS, MAX_RETRY_BACKOFF_NS);
    match retry_after_ns {
        Some(ra) if ra > clamped => ra.min(MAX_RETRY_BACKOFF_NS),
        _ => clamped,
    }
}

/// Sans-IO durable leader-fenced outbox (`C05-7`, `C08-2`, `C08-4`, `D7.2-5`, `O85-2`, `O110-9`).
#[derive(Clone, Debug)]
pub struct OutboxCore {
    active_leader: FenceLease,
    lease_ttl_ns: i64,
    /// Per-record policy & cursor checkpoint book (committed atomically with intents).
    policy_states: BTreeMap<(String, String, String), NotificationPolicyState>,
    /// Per-record delivery book keyed by deterministic `delivery_id`.
    deliveries: BTreeMap<String, DeliveryRecord>,
}

impl OutboxCore {
    pub fn new(initial_leader: FenceLease, lease_ttl_ns: i64) -> WorkflowResult<Self> {
        if initial_leader.group_id.is_empty()
            || initial_leader.term == 0
            || initial_leader.worker_id.is_empty()
            || lease_ttl_ns < MIN_RETRY_BACKOFF_NS
        {
            return Err(WorkflowError::Invalid("outbox_init_invalid"));
        }
        Ok(Self {
            active_leader: initial_leader,
            lease_ttl_ns,
            policy_states: BTreeMap::new(),
            deliveries: BTreeMap::new(),
        })
    }

    /// Advances active leadership to a strictly newer monotonic fence term (`D7.2-5`).
    pub fn advance_leader(&mut self, next_leader: FenceLease) -> WorkflowResult<()> {
        if next_leader.group_id != self.active_leader.group_id
            || next_leader.term <= self.active_leader.term
            || next_leader.worker_id.is_empty()
        {
            return Err(WorkflowError::Stale("outbox_leader_term_not_monotonic"));
        }
        self.active_leader = next_leader;
        Ok(())
    }

    /// Returns the currently active leader lease.
    pub fn active_leader(&self) -> &FenceLease {
        &self.active_leader
    }

    fn validate_lease(&self, lease: &FenceLease) -> WorkflowResult<()> {
        if lease.group_id != self.active_leader.group_id
            || lease.term != self.active_leader.term
            || lease.worker_id != self.active_leader.worker_id
        {
            return Err(WorkflowError::Stale("outbox_lease_stale"));
        }
        Ok(())
    }

    /// Atomically commits a policy state + cursor checkpoint AND all produced intents in one
    /// control transaction (`C05-7`). Submitting an already-existing `IntentKey` is idempotent
    /// and never creates a duplicate delivery (`OutboxFencedClaim::IdempotentSubmitNoDuplicateIntent`).
    pub fn submit_atomic(
        &mut self,
        lease: &FenceLease,
        expected_policy_version: u64,
        next_policy: NotificationPolicyState,
        intents: Vec<OutboxIntent>,
    ) -> WorkflowResult<Vec<String>> {
        self.validate_lease(lease)?;
        let pkey = (
            next_policy.org_id.clone(),
            next_policy.policy_id.clone(),
            next_policy.entity_id.clone(),
        );
        let cur_ver = self
            .policy_states
            .get(&pkey)
            .map(|s| s.version)
            .unwrap_or(0);
        if expected_policy_version != cur_ver {
            return Err(WorkflowError::version_conflict(cur_ver));
        }
        if intents.iter().any(|i| i.eligible_at_ns <= 0) {
            return Err(WorkflowError::Invalid("outbox_intent_invalid_time"));
        }

        let mut ids = Vec::with_capacity(intents.len());
        for intent in intents {
            let id = intent.key.delivery_id().to_string();
            ids.push(id.clone());
            self.deliveries
                .entry(id.clone())
                .or_insert_with(|| DeliveryRecord {
                    delivery_id: id,
                    key: intent.key,
                    payload: intent.payload,
                    phase: DeliveryPhase::Pending,
                    first_eligible_ns: intent.eligible_at_ns,
                    next_eligible_ns: intent.eligible_at_ns,
                    attempts: 0,
                    active_claim: None,
                    history: Vec::new(),
                });
        }
        self.policy_states.insert(pkey, next_policy);
        Ok(ids)
    }

    /// Submits standalone intents (e.g., event webhooks) idempotently under an active fence.
    pub fn enqueue_intents(
        &mut self,
        lease: &FenceLease,
        intents: Vec<OutboxIntent>,
    ) -> WorkflowResult<Vec<String>> {
        self.validate_lease(lease)?;
        if intents.iter().any(|i| i.eligible_at_ns <= 0) {
            return Err(WorkflowError::Invalid("outbox_intent_invalid_time"));
        }
        let mut ids = Vec::with_capacity(intents.len());
        for intent in intents {
            let id = intent.key.delivery_id().to_string();
            ids.push(id.clone());
            self.deliveries
                .entry(id.clone())
                .or_insert_with(|| DeliveryRecord {
                    delivery_id: id,
                    key: intent.key,
                    payload: intent.payload,
                    phase: DeliveryPhase::Pending,
                    first_eligible_ns: intent.eligible_at_ns,
                    next_eligible_ns: intent.eligible_at_ns,
                    attempts: 0,
                    active_claim: None,
                    history: Vec::new(),
                });
        }
        Ok(ids)
    }

    /// Reclaims any claimed deliveries whose lease has expired as of `now_ns`.
    /// Note: if the previous worker already delivered to the external provider before crashing,
    /// reclaiming permits a subsequent attempt with the same `delivery_id` (`O110-9`, `D7.2-5`).
    pub fn expire_leases(&mut self, now_ns: i64) -> usize {
        let mut reclaimed = 0usize;
        for rec in self.deliveries.values_mut() {
            if rec.phase == DeliveryPhase::Claimed
                && let Some(claim) = &rec.active_claim
                && now_ns >= claim.lease_expires_ns
            {
                rec.active_claim = None;
                let window_exhausted =
                    now_ns.saturating_sub(rec.first_eligible_ns) >= MAX_RETRY_WINDOW_NS;
                if rec.attempts >= MAX_RETRY_ATTEMPTS || window_exhausted {
                    rec.phase = DeliveryPhase::Terminal;
                } else {
                    rec.phase = DeliveryPhase::Pending;
                    rec.next_eligible_ns = now_ns;
                }
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Claims up to `limit` due pending deliveries for `org_id` under `lease` (`C08-2`).
    pub fn claim(
        &mut self,
        lease: &FenceLease,
        org_id: &str,
        now_ns: i64,
        limit: usize,
    ) -> WorkflowResult<Vec<DeliveryRecord>> {
        self.validate_lease(lease)?;
        if now_ns <= 0 || limit == 0 || limit > MAX_CLAIM_BATCH {
            return Err(WorkflowError::Invalid("outbox_claim_invalid"));
        }
        self.expire_leases(now_ns);

        let mut claimed = Vec::new();
        for rec in self.deliveries.values_mut() {
            if claimed.len() >= limit {
                break;
            }
            if rec.key.org_id != org_id
                || rec.phase != DeliveryPhase::Pending
                || now_ns < rec.next_eligible_ns
            {
                continue;
            }
            let window_exhausted =
                now_ns.saturating_sub(rec.first_eligible_ns) >= MAX_RETRY_WINDOW_NS;
            if rec.attempts >= MAX_RETRY_ATTEMPTS || window_exhausted {
                rec.phase = DeliveryPhase::Terminal;
                continue;
            }
            rec.attempts += 1;
            rec.phase = DeliveryPhase::Claimed;
            rec.active_claim = Some(ActiveClaim {
                attempt: rec.attempts,
                lease: lease.clone(),
                claimed_at_ns: now_ns,
                lease_expires_ns: now_ns.saturating_add(self.lease_ttl_ns),
            });
            claimed.push(rec.clone());
        }
        Ok(claimed)
    }

    /// Completes a claimed attempt, fenced by active leader lease AND matching `(attempt, lease)`
    /// (`C08-2`, `D7.2-5`, `O36-1`).
    ///
    /// - Deposed workers (`lease != active_leader`) are rejected with `WorkflowError::Stale`.
    /// - Mismatched `attempt` or expired claim is rejected with `WorkflowError::Stale`.
    /// - `DeliveryOutcome::Unknown` transitions to `DeliveryPhase::Unknown`, remaining permanently
    ///   visible with the exact same `delivery_id`.
    /// - `DeliveryOutcome::Retry` schedules next attempt using deterministic hash-jittered backoff
    ///   (`1s..=15m`, honoring `Retry-After`) while reusing the exact same `delivery_id`, or
    ///   transitions to `Terminal` when `MAX_RETRY_ATTEMPTS` (12) or `MAX_RETRY_WINDOW_NS` (24h)
    ///   is exhausted.
    pub fn complete(
        &mut self,
        lease: &FenceLease,
        delivery_id: &str,
        attempt: u32,
        outcome: DeliveryOutcome,
        now_ns: i64,
    ) -> WorkflowResult<DeliveryRecord> {
        self.validate_lease(lease)?;
        if now_ns <= 0 {
            return Err(WorkflowError::Invalid("outbox_complete_invalid_time"));
        }
        let rec = self
            .deliveries
            .get_mut(delivery_id)
            .ok_or(WorkflowError::NotFound("outbox_delivery_not_found"))?;
        if rec.phase != DeliveryPhase::Claimed {
            return Err(WorkflowError::Stale("outbox_delivery_not_claimed"));
        }
        let Some(active) = &rec.active_claim else {
            return Err(WorkflowError::Stale("outbox_missing_claim"));
        };
        if now_ns < active.claimed_at_ns {
            return Err(WorkflowError::Invalid("outbox_complete_time_before_claim"));
        }
        if active.attempt != attempt || active.lease != *lease || now_ns >= active.lease_expires_ns
        {
            return Err(WorkflowError::Stale("outbox_claim_fence_mismatch"));
        }

        rec.active_claim = None;
        rec.history.push(AttemptHistory {
            attempt,
            lease_term: lease.term,
            worker_id: lease.worker_id.clone(),
            completed_at_ns: now_ns,
            outcome: outcome.clone(),
        });

        match outcome {
            DeliveryOutcome::Accepted { .. } => {
                rec.phase = DeliveryPhase::Accepted;
            }
            DeliveryOutcome::Terminal { .. } => {
                rec.phase = DeliveryPhase::Terminal;
            }
            DeliveryOutcome::Unknown { .. } => {
                // C08-2: unknown stays visible keeping the exact same delivery_id.
                rec.phase = DeliveryPhase::Unknown;
            }
            DeliveryOutcome::Retry { retry_after_ns, .. } => {
                let delay = compute_retry_delay_ns(&rec.delivery_id, attempt, retry_after_ns);
                let next_at = now_ns.saturating_add(delay);
                let window_exhausted =
                    next_at.saturating_sub(rec.first_eligible_ns) > MAX_RETRY_WINDOW_NS;
                if rec.attempts >= MAX_RETRY_ATTEMPTS || window_exhausted {
                    rec.phase = DeliveryPhase::Terminal;
                } else {
                    rec.phase = DeliveryPhase::Pending;
                    rec.next_eligible_ns = next_at;
                }
            }
        }
        Ok(rec.clone())
    }

    /// Reads one delivery record by ID (including `Unknown` deliveries, which always remain visible).
    pub fn get_delivery(&self, delivery_id: &str) -> Option<&DeliveryRecord> {
        self.deliveries.get(delivery_id)
    }

    /// Lists all deliveries for an org (optionally filtered by phase).
    pub fn list_deliveries(
        &self,
        org_id: &str,
        phase: Option<DeliveryPhase>,
    ) -> Vec<&DeliveryRecord> {
        self.deliveries
            .values()
            .filter(|d| d.key.org_id == org_id && phase.is_none_or(|p| d.phase == p))
            .collect()
    }

    /// Reads the committed policy state & cursor checkpoint.
    pub fn get_policy_state(
        &self,
        org_id: &str,
        policy_id: &str,
        entity_id: &str,
    ) -> Option<&NotificationPolicyState> {
        self.policy_states.get(&(
            org_id.to_owned(),
            policy_id.to_owned(),
            entity_id.to_owned(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Event Webhooks Derived from Committed Transitions (O93-1)

/// Closed set of transition event webhook names (`O93-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EventName {
    #[serde(rename = "incident.opened")]
    IncidentOpened,
    #[serde(rename = "incident.acknowledged")]
    IncidentAcknowledged,
    #[serde(rename = "incident.resolved")]
    IncidentResolved,
    #[serde(rename = "issue.new")]
    IssueNew,
    #[serde(rename = "issue.regressed")]
    IssueRegressed,
    #[serde(rename = "issue.resolved")]
    IssueResolved,
    #[serde(rename = "issue.reopened")]
    IssueReopened,
    #[serde(rename = "release.registered")]
    ReleaseRegistered,
    #[serde(rename = "test.ping")]
    TestPing,
}

impl EventName {
    pub const fn ordinal(self) -> u64 {
        match self {
            Self::IncidentOpened => 1,
            Self::IncidentAcknowledged => 2,
            Self::IncidentResolved => 3,
            Self::IssueNew => 4,
            Self::IssueRegressed => 5,
            Self::IssueResolved => 6,
            Self::IssueReopened => 7,
            Self::ReleaseRegistered => 8,
            Self::TestPing => 9,
        }
    }
}

/// Committed state transition from which event webhook intents are derived (`O93-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedTransition {
    pub org_id: String,
    pub project_id: String,
    pub entity_id: String,
    pub event: EventName,
    pub committed_revision: u64,
    pub occurred_at_ns: i64,
}

/// Derives signed event webhook outbox intents for all subscribed endpoints from a committed
/// transition, giving each `(transition, endpoint)` its own deterministic `delivery_id` (`O93-1`).
pub fn derive_event_webhook_intents(
    transition: &CommittedTransition,
    endpoints: &[Destination],
) -> Vec<OutboxIntent> {
    let policy_id = deterministic_id(
        b"soundpost.event.feed.policy.v1\0",
        &[
            transition.org_id.as_bytes(),
            transition.project_id.as_bytes(),
        ],
    )
    .to_string();

    let mut intents = Vec::new();
    for ep in endpoints {
        if !ep.enabled || ep.org_id != transition.org_id || ep.channel != ChannelKind::EventWebhook
        {
            continue;
        }
        let subscribed = transition.event == EventName::TestPing
            || ep.subscribed_events.contains(&transition.event);
        if !subscribed {
            continue;
        }
        let key = IntentKey {
            org_id: transition.org_id.clone(),
            policy_id: policy_id.clone(),
            entity_id: transition.entity_id.clone(),
            impact_rev: transition.committed_revision,
            delivery_kind: DeliveryKind::Event,
            recipient: ep.id.clone(),
            ordinal: transition.event.ordinal(),
        };
        intents.push(OutboxIntent {
            key,
            payload: serde_json::json!({
                "event": transition.event,
                "org_id": transition.org_id,
                "project_id": transition.project_id,
                "entity_id": transition.entity_id,
                "committed_revision": transition.committed_revision,
                "occurred_at_ns": transition.occurred_at_ns,
            }),
            eligible_at_ns: transition.occurred_at_ns,
        });
    }
    intents
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 Signed Webhook Wire Signing & Freshness Verification (C08-4)

/// Minimum webhook HMAC secret length in bytes.
pub const MIN_WEBHOOK_SECRET_LEN: usize = 16;

/// Signs a webhook attempt using `ring` HMAC-SHA256 (`C08-4`):
/// `v1=<hex HMAC-SHA256(secret, "<unix_ts>.<delivery_id>.<exact_body>")>`.
pub fn sign_webhook(
    secret: &[u8],
    unix_secs: i64,
    delivery_id: &str,
    exact_body: &[u8],
) -> WorkflowResult<String> {
    if secret.len() < MIN_WEBHOOK_SECRET_LEN || delivery_id.is_empty() {
        return Err(WorkflowError::Invalid("webhook_sign_invalid_inputs"));
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(unix_secs.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(delivery_id.as_bytes());
    ctx.update(b".");
    ctx.update(exact_body);
    let tag = ctx.sign();
    Ok(format!("v1={}", hex_encode(tag.as_ref())))
}

/// Verifies a webhook signature header AND 5-minute freshness window (`C08-4`) in constant time
/// using `ring::hmac::verify`.
pub fn verify_webhook_signature(
    secret: &[u8],
    signature_header: &str,
    unix_secs: i64,
    now_unix_secs: i64,
    delivery_id: &str,
    exact_body: &[u8],
) -> WorkflowResult<()> {
    if secret.len() < MIN_WEBHOOK_SECRET_LEN || delivery_id.is_empty() {
        return Err(WorkflowError::Invalid("webhook_verify_invalid_inputs"));
    }
    if (now_unix_secs - unix_secs).abs() > WEBHOOK_REPLAY_WINDOW_SECS {
        return Err(WorkflowError::Stale("webhook_timestamp_outside_5m_window"));
    }
    let hex_tag = signature_header
        .strip_prefix("v1=")
        .ok_or(WorkflowError::Forbidden("webhook_signature_format_invalid"))?;
    let tag_bytes =
        hex_decode(hex_tag).ok_or(WorkflowError::Forbidden("webhook_signature_hex_invalid"))?;

    let mut msg = Vec::with_capacity(32 + delivery_id.len() + exact_body.len());
    msg.extend_from_slice(unix_secs.to_string().as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(delivery_id.as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(exact_body);

    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, &msg, &tag_bytes)
        .map_err(|_| WorkflowError::Forbidden("webhook_signature_mismatch"))
}

// ---------------------------------------------------------------------------
// HTTP Status Outcome Classification (O36-1, C08-4)

/// Classifies an HTTP webhook response status code into a `DeliveryOutcome` (`O36-1`):
/// - `2xx` -> `Accepted`
/// - `3xx` -> `Terminal("redirect_refused")` (redirects are NEVER followed, `C08-4`)
/// - `408`, `429`, `5xx` -> `Retry` reusing the exact same `delivery_id` (`O36-1`)
/// - Other `4xx` -> `Terminal`
pub fn classify_http_outcome(
    status: StatusCode,
    headers: &HeaderMap,
    receipt_header: Option<&str>,
) -> DeliveryOutcome {
    let code = status.as_u16();
    let retry_after_ns = parse_retry_after_ns(headers);
    if (200..300).contains(&code) {
        DeliveryOutcome::Accepted {
            provider_id: receipt_header.map(str::to_owned),
        }
    } else if (300..400).contains(&code) {
        DeliveryOutcome::Terminal {
            code: "redirect_refused".to_owned(),
        }
    } else if code == 408 || code == 429 || code >= 500 {
        DeliveryOutcome::Retry {
            code: format!("http_{code}"),
            retry_after_ns,
        }
    } else {
        DeliveryOutcome::Terminal {
            code: format!("http_{code}"),
        }
    }
}

/// Parses numeric `Retry-After` seconds header, capped at `MAX_RETRY_BACKOFF_NS`.
pub fn parse_retry_after_ns(headers: &HeaderMap) -> Option<i64> {
    let val = headers.get("retry-after")?.to_str().ok()?.trim();
    let secs: i64 = val.parse().ok()?;
    if secs <= 0 {
        return None;
    }
    Some(secs.saturating_mul(1_000_000_000).min(MAX_RETRY_BACKOFF_NS))
}

// ---------------------------------------------------------------------------
// SSRF-Validated IP-Pinned Egress Dialer & TLS HTTP Transport (C08-4, D11-6)

/// Default maximum HTTP response body read by `EgressDialer::send_https`: 1 MiB.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Hard byte cap per SMTP reply line (RFC 5321 allows 512 bytes; we cap generously at 4 KiB).
pub const MAX_SMTP_LINE_BYTES: usize = 4096;

/// Formats an HTTP `Host` header value with proper RFC 9110 IPv6 bracketing.
pub(crate) fn format_host_header(host: &str, port: u16) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let bracketed = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    };
    if port == 443 {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

/// SSRF-validating, IP-pinning outbound dialer built on `sp_auth::egress::EgressPolicy` and
/// `tokio-rustls` (`C08-4`, `D11-6`). Redirects are never followed.
#[derive(Clone)]
pub struct EgressDialer {
    policy: EgressPolicy,
    tls_config: Arc<ClientConfig>,
    timeout: Duration,
    #[cfg(test)]
    pinned_override: Option<SocketAddr>,
}

impl EgressDialer {
    /// Creates an egress dialer with an explicit `EgressPolicy` and `rustls::ClientConfig`.
    pub fn new(
        policy: EgressPolicy,
        tls_config: Arc<ClientConfig>,
        timeout: Duration,
    ) -> WorkflowResult<Self> {
        if policy.allows_redirects() {
            return Err(WorkflowError::Invalid("egress_redirects_must_be_disabled"));
        }
        Ok(Self {
            policy,
            tls_config,
            timeout,
            #[cfg(test)]
            pinned_override: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_pinned_override(mut self, addr: SocketAddr) -> Self {
        self.pinned_override = Some(addr);
        self
    }

    /// Validates an outbound URL against SSRF policy (`sp_auth::egress`).
    pub fn validate_url(&self, raw_url: &str) -> WorkflowResult<ValidatedUrl> {
        self.policy
            .validate_url(raw_url)
            .map_err(|_| WorkflowError::Forbidden("egress_url_blocked"))
    }

    /// Resolves DNS and validates EVERY returned IP against `EgressPolicy` before returning the
    /// pinned `SocketAddr` to dial (prevents DNS rebinding SSRF).
    pub async fn resolve_and_pin(
        &self,
        host: &str,
        port: u16,
        literal_ip: Option<IpAddr>,
    ) -> WorkflowResult<SocketAddr> {
        if let Some(ip) = literal_ip {
            let allowed = self
                .policy
                .validate_resolved_ips(&[ip])
                .map_err(|_| WorkflowError::Forbidden("egress_ip_blocked"))?;
            return Ok(SocketAddr::new(allowed[0], port));
        }
        #[cfg(test)]
        if let Some(override_addr) = self.pinned_override {
            return Ok(override_addr);
        }
        let addrs: Vec<SocketAddr> =
            tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| WorkflowError::Unavailable("egress_dns_timeout"))?
                .map_err(|_| WorkflowError::Unavailable("egress_dns_failed"))?
                .collect();
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        let validated = self
            .policy
            .validate_resolved_ips(&ips)
            .map_err(|_| WorkflowError::Forbidden("egress_ip_blocked"))?;
        Ok(SocketAddr::new(validated[0], port))
    }

    /// Opens a raw TCP connection to a validated, pinned IP address.
    pub async fn connect_tcp(&self, addr: SocketAddr) -> WorkflowResult<TcpStream> {
        tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| WorkflowError::Unavailable("egress_connect_timeout"))?
            .map_err(|_| WorkflowError::Unavailable("egress_connect_failed"))
    }

    /// Upgrades a connected `TcpStream` to TLS using the validated target `host` for SNI & cert
    /// verification (even though TCP dialed the pinned IP!).
    pub async fn upgrade_tls(
        &self,
        stream: TcpStream,
        server_name: &str,
    ) -> WorkflowResult<tokio_rustls::client::TlsStream<TcpStream>> {
        let sni = ServerName::try_from(server_name.to_owned())
            .map_err(|_| WorkflowError::Invalid("egress_invalid_sni"))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        tokio::time::timeout(self.timeout, connector.connect(sni, stream))
            .await
            .map_err(|_| WorkflowError::Unavailable("egress_tls_timeout"))?
            .map_err(|_| WorkflowError::Unavailable("egress_tls_failed"))
    }

    /// Executes a single HTTPS HTTP/1.1 request over an IP-pinned TLS connection with NO
    /// redirects (`C08-4`) and the default 1 MiB response body cap.
    pub async fn send_https(
        &self,
        method: Method,
        raw_url: &str,
        extra_headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<(StatusCode, HeaderMap, Bytes), EgressHttpError> {
        self.send_https_capped(
            method,
            raw_url,
            extra_headers,
            body,
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// Executes a single HTTPS HTTP/1.1 request over an IP-pinned TLS connection with NO
    /// redirects (`C08-4`) and an explicit `max_response_bytes` cap so hostile endpoints cannot
    /// exhaust worker memory.
    pub async fn send_https_capped(
        &self,
        method: Method,
        raw_url: &str,
        extra_headers: &[(&str, String)],
        body: Bytes,
        max_response_bytes: usize,
    ) -> Result<(StatusCode, HeaderMap, Bytes), EgressHttpError> {
        let validated = self
            .validate_url(raw_url)
            .map_err(|_| EgressHttpError::Blocked)?;
        if validated.scheme != "https" {
            return Err(EgressHttpError::Blocked);
        }
        let port = validated.port.unwrap_or(443);
        let pinned = self
            .resolve_and_pin(&validated.host, port, validated.literal_ip)
            .await
            .map_err(|e| match e {
                WorkflowError::Forbidden(_) => EgressHttpError::Blocked,
                _ => EgressHttpError::BeforeWrite("dns_failed"),
            })?;
        let tcp = self
            .connect_tcp(pinned)
            .await
            .map_err(|_| EgressHttpError::BeforeWrite("connect_failed"))?;
        let tls = self
            .upgrade_tls(tcp, &validated.host)
            .await
            .map_err(|_| EgressHttpError::BeforeWrite("tls_failed"))?;

        let io = TokioIo::new(tls);
        let (mut sender, conn) =
            match tokio::time::timeout(self.timeout, hyper::client::conn::http1::handshake(io))
                .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) | Err(_) => {
                    return Err(EgressHttpError::BeforeWrite("http_handshake_failed"));
                }
            };
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let path_q = if validated.path_and_query.is_empty() {
            "/"
        } else {
            validated.path_and_query.as_str()
        };
        let host_header = format_host_header(&validated.host, port);
        let mut req_builder = Request::builder()
            .method(method)
            .uri(path_q)
            .header("host", host_header)
            .header("content-length", body.len().to_string());
        for (k, v) in extra_headers {
            if let Ok(hv) = HeaderValue::from_str(v) {
                req_builder = req_builder.header(*k, hv);
            }
        }
        let req = req_builder
            .body(Full::new(body))
            .map_err(|_| EgressHttpError::BeforeWrite("request_build_failed"))?;

        let resp: hyper::Response<Incoming> =
            match tokio::time::timeout(self.timeout, sender.send_request(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(_)) | Err(_) => {
                    conn_task.abort();
                    return Err(EgressHttpError::AfterWriteUnknown("transport_after_write"));
                }
            };

        let status = resp.status();
        let headers = resp.headers().clone();
        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        let read_res = tokio::time::timeout(self.timeout, async {
            while let Some(frame_res) = body_stream.frame().await {
                let frame = frame_res.map_err(|_| "body_read_failed")?;
                if let Some(chunk) = frame.data_ref() {
                    if collected.len().saturating_add(chunk.len()) > max_response_bytes {
                        return Err("response_too_large");
                    }
                    collected.extend_from_slice(chunk);
                }
            }
            Ok(())
        })
        .await;
        conn_task.abort();
        match read_res {
            Ok(Ok(())) => Ok((status, headers, Bytes::from(collected))),
            Ok(Err(code)) => Err(EgressHttpError::AfterWriteUnknown(code)),
            Err(_) => Err(EgressHttpError::AfterWriteUnknown("body_read_timeout")),
        }
    }
}

/// Distinguishes definite pre-write refusal from ambiguous post-write transport failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressHttpError {
    Blocked,
    BeforeWrite(&'static str),
    AfterWriteUnknown(&'static str),
}

// ---------------------------------------------------------------------------
// Owned Signed Webhook Sender (C08-4, D11-6, O36-1)

/// Owned HTTPS HMAC-SHA256 signed webhook delivery provider (`C08-4`, `D11-6`).
pub struct WebhookSender {
    dialer: EgressDialer,
}

impl WebhookSender {
    pub fn new(dialer: EgressDialer) -> Self {
        Self { dialer }
    }

    /// Delivers one signed webhook attempt over SSRF-pinned HTTPS with NO redirects.
    pub async fn send(
        &self,
        endpoint_url: &str,
        secret: &[u8],
        delivery_id: &str,
        attempt_unix_secs: i64,
        exact_body: &[u8],
    ) -> DeliveryOutcome {
        let Ok(sig) = sign_webhook(secret, attempt_unix_secs, delivery_id, exact_body) else {
            return DeliveryOutcome::Terminal {
                code: "secret_invalid".to_owned(),
            };
        };
        let headers = [
            ("content-type", "application/json".to_owned()),
            ("user-agent", "Soundpost-Webhook/1".to_owned()),
            (HEADER_DELIVERY_ID, delivery_id.to_owned()),
            (HEADER_TIMESTAMP, attempt_unix_secs.to_string()),
            (HEADER_SIGNATURE, sig),
        ];
        match self
            .dialer
            .send_https(
                Method::POST,
                endpoint_url,
                &headers,
                Bytes::copy_from_slice(exact_body),
            )
            .await
        {
            Ok((status, resp_headers, _)) => {
                let receipt = resp_headers
                    .get(HEADER_RECEIPT_ID)
                    .and_then(|v| v.to_str().ok());
                classify_http_outcome(status, &resp_headers, receipt)
            }
            Err(EgressHttpError::Blocked) => DeliveryOutcome::Terminal {
                code: "egress_blocked".to_owned(),
            },
            Err(EgressHttpError::BeforeWrite(code)) => DeliveryOutcome::Retry {
                code: code.to_owned(),
                retry_after_ns: None,
            },
            Err(EgressHttpError::AfterWriteUnknown(code)) => DeliveryOutcome::Unknown {
                code: code.to_owned(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Owned Telegram Bot API Sender (C08-4, D11-6)

/// Default Telegram Bot API origin.
pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";

#[derive(Deserialize)]
struct TelegramApiResponse {
    ok: bool,
    #[serde(default)]
    error_code: i32,
    #[serde(default)]
    result: Option<TelegramResult>,
    #[serde(default)]
    parameters: Option<TelegramParams>,
}

#[derive(Deserialize)]
struct TelegramResult {
    #[serde(default)]
    message_id: i64,
}

#[derive(Deserialize)]
struct TelegramParams {
    #[serde(default)]
    retry_after: i64,
}

/// Owned HTTPS Telegram Bot API sender (`C08-4`, `D11-6`).
pub struct TelegramSender {
    dialer: EgressDialer,
    api_base: String,
}

impl TelegramSender {
    pub fn new(dialer: EgressDialer, api_base: Option<&str>) -> WorkflowResult<Self> {
        let base = api_base
            .unwrap_or(DEFAULT_TELEGRAM_API_BASE)
            .trim_end_matches('/')
            .to_owned();
        let validated = dialer.validate_url(&base)?;
        if validated.scheme != "https" {
            return Err(WorkflowError::Invalid("telegram_api_must_be_https"));
        }
        Ok(Self {
            dialer,
            api_base: base,
        })
    }

    /// Sends a Telegram `sendMessage` request over SSRF-pinned HTTPS. Never includes the bot token
    /// in any returned error or code string.
    pub async fn send_message(
        &self,
        bot_token: &str,
        chat_id: &str,
        text: &str,
    ) -> DeliveryOutcome {
        if bot_token.is_empty()
            || bot_token.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || chat_id.is_empty()
        {
            return DeliveryOutcome::Terminal {
                code: "telegram_config_invalid".to_owned(),
            };
        }
        let body = serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "disable_web_page_preview": true,
        });
        let Ok(payload) = serde_json::to_vec(&body) else {
            return DeliveryOutcome::Terminal {
                code: "telegram_encode_failed".to_owned(),
            };
        };
        let url = Zeroizing::new(format!("{}/bot{bot_token}/sendMessage", self.api_base));
        let headers = [("content-type", "application/json".to_owned())];
        match self
            .dialer
            .send_https(Method::POST, &url, &headers, Bytes::from(payload))
            .await
        {
            Ok((status, resp_headers, resp_body)) => {
                let parsed = serde_json::from_slice::<TelegramApiResponse>(&resp_body).ok();
                let mut after = parse_retry_after_ns(&resp_headers);
                if let Some(ra) = parsed
                    .as_ref()
                    .and_then(|r| r.parameters.as_ref())
                    .map(|p| p.retry_after)
                    && ra > 0
                {
                    let ra_ns = ra.saturating_mul(1_000_000_000).min(MAX_RETRY_BACKOFF_NS);
                    after = Some(after.map_or(ra_ns, |h| h.max(ra_ns)));
                }
                let code = status.as_u16();
                if (200..300).contains(&code) {
                    if let Some(tr) = parsed {
                        if tr.ok
                            && let Some(res) = tr.result
                            && res.message_id > 0
                        {
                            return DeliveryOutcome::Accepted {
                                provider_id: Some(res.message_id.to_string()),
                            };
                        }
                        if !tr.ok && tr.error_code == 429 {
                            return DeliveryOutcome::Retry {
                                code: "rate_limited".to_owned(),
                                retry_after_ns: after,
                            };
                        }
                    }
                    DeliveryOutcome::Unknown {
                        code: "telegram_bad_response".to_owned(),
                    }
                } else if (300..400).contains(&code) {
                    DeliveryOutcome::Terminal {
                        code: "redirect_refused".to_owned(),
                    }
                } else if code == 408 || code == 429 || code >= 500 {
                    DeliveryOutcome::Retry {
                        code: format!("http_{code}"),
                        retry_after_ns: after,
                    }
                } else {
                    DeliveryOutcome::Terminal {
                        code: format!("http_{code}"),
                    }
                }
            }
            Err(EgressHttpError::Blocked) => DeliveryOutcome::Terminal {
                code: "egress_blocked".to_owned(),
            },
            Err(EgressHttpError::BeforeWrite(c)) => DeliveryOutcome::Retry {
                code: c.to_owned(),
                retry_after_ns: None,
            },
            Err(EgressHttpError::AfterWriteUnknown(c)) => {
                DeliveryOutcome::Unknown { code: c.to_owned() }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Owned SMTP Client: STARTTLS / Implicit TLS + AUTH PLAIN / LOGIN (C08-4, D11-6)

/// Required SMTP transport security mode (no plaintext mode exists).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    /// Connects with TLS from the first byte (SMTPS / port 465).
    ImplicitTls,
    /// Upgrades with `STARTTLS` before AUTH/MAIL (submission / port 587); refuses if server
    /// does not advertise `STARTTLS`.
    StartTls,
}

/// SMTP authentication mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpAuthMode {
    Plain,
    Login,
    None,
}

/// Configuration for the owned SMTP submission client (`C08-4`, `D11-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub tls_mode: SmtpTlsMode,
    pub auth_mode: SmtpAuthMode,
    pub from_addr: String,
    pub username: String,
    pub local_ehlo: String,
}

impl SmtpConfig {
    pub fn validate(&self) -> WorkflowResult<()> {
        if self.host.is_empty()
            || self.port == 0
            || !is_clean_email(&self.from_addr)
            || self.username.contains(['\r', '\n', '\0'])
            || self.local_ehlo.contains(['\r', '\n', '\0', ' '])
        {
            return Err(WorkflowError::Invalid("smtp_config_invalid"));
        }
        if self.auth_mode != SmtpAuthMode::None && self.username.is_empty() {
            return Err(WorkflowError::Invalid("smtp_auth_requires_username"));
        }
        Ok(())
    }
}

fn is_clean_email(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && addr
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && !matches!(b, b'<' | b'>' | b',' | b';'))
}

/// Owned SMTP client over SSRF-pinned `EgressDialer` + `tokio-rustls` supporting `ImplicitTls`
/// and `StartTls`, `AUTH PLAIN` and `AUTH LOGIN`, and accurate post-`DATA` `Unknown` tracking.
pub struct SmtpSender {
    cfg: SmtpConfig,
    dialer: EgressDialer,
}

impl SmtpSender {
    pub fn new(cfg: SmtpConfig, dialer: EgressDialer) -> WorkflowResult<Self> {
        cfg.validate()?;
        Ok(Self { cfg, dialer })
    }

    /// Sends one email notification over SSRF-pinned TLS SMTP.
    pub async fn send(
        &self,
        recipient_email: &str,
        password: Option<&str>,
        subject: &str,
        body: &str,
    ) -> DeliveryOutcome {
        if !is_clean_email(recipient_email) || subject.contains(['\r', '\n', '\0']) {
            return DeliveryOutcome::Terminal {
                code: "smtp_recipient_invalid".to_owned(),
            };
        }
        let literal_ip = self.cfg.host.parse::<IpAddr>().ok();
        let pinned = match self
            .dialer
            .resolve_and_pin(&self.cfg.host, self.cfg.port, literal_ip)
            .await
        {
            Ok(addr) => addr,
            Err(WorkflowError::Forbidden(_)) => {
                return DeliveryOutcome::Terminal {
                    code: "egress_blocked".to_owned(),
                };
            }
            Err(_) => {
                return DeliveryOutcome::Retry {
                    code: "smtp_dns_failed".to_owned(),
                    retry_after_ns: None,
                };
            }
        };

        let tcp = match self.dialer.connect_tcp(pinned).await {
            Ok(s) => s,
            Err(_) => {
                return DeliveryOutcome::Retry {
                    code: "smtp_connect_failed".to_owned(),
                    retry_after_ns: None,
                };
            }
        };

        match self.cfg.tls_mode {
            SmtpTlsMode::ImplicitTls => {
                let tls = match self.dialer.upgrade_tls(tcp, &self.cfg.host).await {
                    Ok(t) => t,
                    Err(_) => {
                        return DeliveryOutcome::Retry {
                            code: "smtp_tls_failed".to_owned(),
                            retry_after_ns: None,
                        };
                    }
                };
                self.run_smtp_session(tls, recipient_email, password, subject, body, true)
                    .await
            }
            SmtpTlsMode::StartTls => {
                let timeout = self.dialer.timeout;
                let mut reader = BufReader::new(tcp);
                let Ok((code, _)) = read_smtp_reply(&mut reader, timeout).await else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_greeting_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 220 {
                    return classify_smtp_code(code, false);
                }
                let ehlo = if self.cfg.local_ehlo.is_empty() {
                    "soundpost.invalid"
                } else {
                    &self.cfg.local_ehlo
                };
                let Ok((code, caps)) =
                    send_smtp_cmd(&mut reader, &format!("EHLO {ehlo}"), timeout).await
                else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_ehlo_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 250 {
                    return classify_smtp_code(code, false);
                }
                if !ehlo_advertises_capability(&caps, "STARTTLS") {
                    return DeliveryOutcome::Terminal {
                        code: "smtp_starttls_unsupported".to_owned(),
                    };
                }
                let Ok((code, _)) = send_smtp_cmd(&mut reader, "STARTTLS", timeout).await else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_starttls_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 220 {
                    return classify_smtp_code(code, false);
                }
                // RFC 3207 / CVE-2021-41184: refuse trailing buffered plaintext bytes injected
                // after the `220` STARTTLS response before upgrading to TLS.
                if !reader.buffer().is_empty() {
                    return DeliveryOutcome::Terminal {
                        code: "smtp_starttls_pipelined_injection".to_owned(),
                    };
                }
                let raw_tcp = reader.into_inner();
                let tls = match self.dialer.upgrade_tls(raw_tcp, &self.cfg.host).await {
                    Ok(t) => t,
                    Err(_) => {
                        return DeliveryOutcome::Retry {
                            code: "smtp_tls_upgrade_failed".to_owned(),
                            retry_after_ns: None,
                        };
                    }
                };
                self.run_smtp_session(tls, recipient_email, password, subject, body, false)
                    .await
            }
        }
    }

    async fn run_smtp_session<S>(
        &self,
        stream: S,
        recipient_email: &str,
        password: Option<&str>,
        subject: &str,
        body: &str,
        expect_greeting: bool,
    ) -> DeliveryOutcome
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let timeout = self.dialer.timeout;
        let mut reader = BufReader::new(stream);
        if expect_greeting {
            let Ok((code, _)) = read_smtp_reply(&mut reader, timeout).await else {
                return DeliveryOutcome::Retry {
                    code: "smtp_greeting_failed".to_owned(),
                    retry_after_ns: None,
                };
            };
            if code != 220 {
                return classify_smtp_code(code, false);
            }
        }
        let ehlo = if self.cfg.local_ehlo.is_empty() {
            "soundpost.invalid"
        } else {
            &self.cfg.local_ehlo
        };
        let Ok((code, _)) = send_smtp_cmd(&mut reader, &format!("EHLO {ehlo}"), timeout).await
        else {
            return DeliveryOutcome::Retry {
                code: "smtp_ehlo_failed".to_owned(),
                retry_after_ns: None,
            };
        };
        if code != 250 {
            return classify_smtp_code(code, false);
        }

        match self.cfg.auth_mode {
            SmtpAuthMode::None => {}
            SmtpAuthMode::Plain => {
                let Some(pwd) = password else {
                    return DeliveryOutcome::Terminal {
                        code: "smtp_password_missing".to_owned(),
                    };
                };
                let mut raw = Zeroizing::new(Vec::new());
                raw.push(0);
                raw.extend_from_slice(self.cfg.username.as_bytes());
                raw.push(0);
                raw.extend_from_slice(pwd.as_bytes());
                let encoded =
                    Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*raw));
                let cmd = Zeroizing::new(format!("AUTH PLAIN {}", *encoded));
                let Ok((code, _)) = send_smtp_cmd(&mut reader, &cmd, timeout).await else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_auth_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 235 {
                    return classify_smtp_code(code, false);
                }
            }
            SmtpAuthMode::Login => {
                let Some(pwd) = password else {
                    return DeliveryOutcome::Terminal {
                        code: "smtp_password_missing".to_owned(),
                    };
                };
                let Ok((code, _)) = send_smtp_cmd(&mut reader, "AUTH LOGIN", timeout).await else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_auth_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 334 {
                    return classify_smtp_code(code, false);
                }
                let u_b64 =
                    base64::engine::general_purpose::STANDARD.encode(self.cfg.username.as_bytes());
                let Ok((code, _)) = send_smtp_cmd(&mut reader, &u_b64, timeout).await else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_auth_user_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 334 {
                    return classify_smtp_code(code, false);
                }
                let p_b64 = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD.encode(pwd.as_bytes()),
                );
                let Ok((code, _)) = send_smtp_cmd(&mut reader, &p_b64, timeout).await else {
                    return DeliveryOutcome::Retry {
                        code: "smtp_auth_pass_failed".to_owned(),
                        retry_after_ns: None,
                    };
                };
                if code != 235 {
                    return classify_smtp_code(code, false);
                }
            }
        }

        let Ok((code, _)) = send_smtp_cmd(
            &mut reader,
            &format!("MAIL FROM:<{}>", self.cfg.from_addr),
            timeout,
        )
        .await
        else {
            return DeliveryOutcome::Retry {
                code: "smtp_mail_from_failed".to_owned(),
                retry_after_ns: None,
            };
        };
        if code != 250 {
            return classify_smtp_code(code, false);
        }

        let Ok((code, _)) = send_smtp_cmd(
            &mut reader,
            &format!("RCPT TO:<{recipient_email}>"),
            timeout,
        )
        .await
        else {
            return DeliveryOutcome::Retry {
                code: "smtp_rcpt_to_failed".to_owned(),
                retry_after_ns: None,
            };
        };
        if code != 250 && code != 251 {
            return classify_smtp_code(code, false);
        }

        let Ok((code, _)) = send_smtp_cmd(&mut reader, "DATA", timeout).await else {
            return DeliveryOutcome::Retry {
                code: "smtp_data_failed".to_owned(),
                retry_after_ns: None,
            };
        };
        if code != 354 {
            return classify_smtp_code(code, false);
        }

        // Dot-stuff message body per RFC 5321 and flush terminating "\r\n.\r\n".
        let mut wire = format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
            self.cfg.from_addr, recipient_email, subject
        );
        for line in body.split('\n') {
            let trimmed = line.strip_suffix('\r').unwrap_or(line);
            if trimmed.starts_with('.') {
                wire.push('.');
            }
            wire.push_str(trimmed);
            wire.push_str("\r\n");
        }
        wire.push_str(".\r\n");

        let write_ok = tokio::time::timeout(timeout, async {
            reader.get_mut().write_all(wire.as_bytes()).await?;
            reader.get_mut().flush().await
        })
        .await
        .is_ok_and(|r| r.is_ok());
        if !write_ok {
            // Terminating dot may have reached the relay -> Unknown (`C08-2`).
            return DeliveryOutcome::Unknown {
                code: "smtp_data_end_transport".to_owned(),
            };
        }

        let Ok((code, reply_text)) = read_smtp_reply(&mut reader, timeout).await else {
            return DeliveryOutcome::Unknown {
                code: "smtp_data_end_eof".to_owned(),
            };
        };
        let _ = send_smtp_cmd(&mut reader, "QUIT", timeout).await;

        if code == 250 {
            DeliveryOutcome::Accepted {
                provider_id: Some(reply_text.trim().to_owned()),
            }
        } else {
            classify_smtp_code(code, true)
        }
    }
}

fn ehlo_advertises_capability(caps: &str, keyword: &str) -> bool {
    caps.lines().any(|line| {
        line.split_ascii_whitespace()
            .next()
            .is_some_and(|tok| tok.eq_ignore_ascii_case(keyword))
    })
}

fn classify_smtp_code(code: u16, after_data_end: bool) -> DeliveryOutcome {
    if (400..500).contains(&code) {
        DeliveryOutcome::Retry {
            code: format!("smtp_{code}"),
            retry_after_ns: None,
        }
    } else if (500..600).contains(&code) {
        DeliveryOutcome::Terminal {
            code: format!("smtp_{code}"),
        }
    } else if after_data_end {
        DeliveryOutcome::Unknown {
            code: format!("smtp_{code}"),
        }
    } else {
        DeliveryOutcome::Retry {
            code: format!("smtp_{code}"),
            retry_after_ns: None,
        }
    }
}

async fn send_smtp_cmd<S>(
    reader: &mut BufReader<S>,
    cmd: &str,
    timeout: Duration,
) -> std::io::Result<(u16, String)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        reader.get_mut().write_all(cmd.as_bytes()).await?;
        reader.get_mut().write_all(b"\r\n").await?;
        reader.get_mut().flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "smtp write timeout"))??;
    read_smtp_reply(reader, timeout).await
}

async fn read_bounded_line<S>(
    reader: &mut BufReader<S>,
    max_bytes: usize,
) -> std::io::Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "smtp eof",
                ));
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "smtp line too long",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len() + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "smtp line too long",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "smtp non-utf8 reply"))
}

async fn read_smtp_reply<S>(
    reader: &mut BufReader<S>,
    timeout: Duration,
) -> std::io::Result<(u16, String)>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(timeout, async {
        let mut full = String::new();
        let mut expected_code: Option<u16> = None;
        for _ in 0..64 {
            let line = read_bounded_line(reader, MAX_SMTP_LINE_BYTES).await?;
            let bytes = line.as_bytes();
            if bytes.len() < 3 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "short smtp reply",
                ));
            }
            let parsed: u16 = std::str::from_utf8(&bytes[..3])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid smtp code")
                })?;
            if let Some(prev) = expected_code {
                if prev != parsed {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "inconsistent multiline smtp code",
                    ));
                }
            } else {
                expected_code = Some(parsed);
            }
            let sep = bytes.get(3).copied();
            if !matches!(sep, None | Some(b' ' | b'-' | b'\r' | b'\n')) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid smtp separator",
                ));
            }
            if bytes.len() > 4 {
                full.push_str(&line[4..]);
            }
            if sep != Some(b'-') {
                return Ok((parsed, full));
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "smtp reply too many lines",
        ))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "smtp read timeout"))?
}
