// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderValue, StatusCode};
use sp_auth::egress::EgressPolicy;
use sp_sim::{Rng, Seed, SimRng, Suite, World, sim};
use sp_workflow::WorkflowError;
use sp_workflow::console::{
    IncidentSearchQuery, IssueSearchQuery, RequestObservation, compute_service_red_metrics,
    escape_markdown_mentions, search_incidents, search_issues,
};
use sp_workflow::exports::{
    ExportLimits, ExportManager, ExportRequest, OrgEpochSnapshot, visibility_fingerprint,
};
use sp_workflow::gitlab::{GitLabClient, encode_project_path, issue_marker};
use sp_workflow::health::{
    DiskStatus, NodeHealthInput, NodeRole, SchemaStatus, ServiceHealthStatus, SourceLifecycle,
    SourcePolicyResource, StoredRuleCondition, UnreadyReason, derive_service_health,
    evaluate_readiness, source_read_view,
};
use sp_workflow::incidents::{
    ActionOrigin, AlertRuleSeverity, ConditionFreshness, ConditionState, DEFAULT_MAX_WINDOW_NS,
    EntityLink, HumanStatus, ImpactSeverity, ImpactSnapshot, IncidentAction, IncidentActionKind,
    IncidentEffect, IncidentState, IncidentTarget, LinkKind, MAX_CONDITION_STATE_BYTES,
    MAX_COUNTED_LATE_COMMANDS, MAX_INCIDENT_STUBS_PER_PROJECT, ProjectIncidentBook,
    apply_incident_action, map_condition_severity, replay_incident,
};
use sp_workflow::notify::{
    ChannelKind, CommittedTransition, DEFAULT_FIRST_REMINDER_NS, DEFAULT_LEASE_TTL_NS,
    DEFAULT_REMINDER_EVERY_NS, DeliveryKind, DeliveryOutcome, DeliveryPhase, Destination,
    DestinationRegistry, EgressDialer, EventName, FenceLease, IntentKey, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_NS, MIN_RETRY_BACKOFF_NS, NotificationPolicyConfig, NotificationPolicyState,
    OutboxCore, OutboxIntent, PolicyInput, SmtpAuthMode, SmtpConfig, SmtpSender, SmtpTlsMode,
    TelegramSender, UrgencyBasis, UrgencyTier, WEBHOOK_REPLAY_WINDOW_SECS, classify_http_outcome,
    compute_retry_delay_ns, decide_notification_policy, derive_event_webhook_intents,
    evaluate_error_urgency, next_digest_ns, sign_webhook, verify_webhook_signature,
};
use sp_workflow::retention::{LIFECYCLE_JOURNAL_DAYS, LifecycleEvidenceJournal, NS_PER_DAY};

fn target() -> IncidentTarget {
    IncidentTarget {
        org_id: "org-1".to_owned(),
        project_id: "proj-1".to_owned(),
        incident_id: "inc-1".to_owned(),
    }
}

fn impact(sev: ImpactSeverity, state: ConditionState, epoch: u64, seq: u64) -> ImpactSnapshot {
    ImpactSnapshot {
        condition_id: "cond-1".to_owned(),
        episode_id: "ep-1".to_owned(),
        severity: sev,
        condition_state: state,
        freshness: ConditionFreshness::Fresh,
        source_epoch: epoch,
        source_seq: seq,
    }
}

// obligation: C08-1, D11-1, D11-5, O26-1, O27-1, O37-1, R02-1, R12-1, R14-1
#[test]
fn incident_reducer_lifecycle_severity_snooze_conflicts_bounds_and_retired_immutability() {
    // O26-1 & O27-1: alert severity vocabulary and condition severity mapping.
    assert_eq!(
        AlertRuleSeverity::parse("warning").unwrap(),
        AlertRuleSeverity::Warning
    );
    assert!(AlertRuleSeverity::parse("bogus").is_err());
    assert_eq!(map_condition_severity("critical"), ImpactSeverity::Critical);
    assert_eq!(map_condition_severity("error"), ImpactSeverity::Major);
    assert_eq!(map_condition_severity("warning"), ImpactSeverity::Minor);
    assert_eq!(map_condition_severity("info"), ImpactSeverity::Minor);
    assert!(map_condition_severity("error") > map_condition_severity("warning"));

    // Open incident
    let s0 = IncidentState::default();
    let (s1, eff1) = apply_incident_action(
        &s0,
        IncidentAction {
            command_id: "cmd-open".to_owned(),
            expected_version: 0,
            target: target(),
            actor: "rule-engine".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Open {
                impact: impact(ImpactSeverity::Minor, ConditionState::Firing, 1, 10),
                title: Some("Elevated warnings".to_owned()),
            },
        },
        1_000,
    )
    .unwrap();
    assert_eq!(s1.version, 1);
    assert_eq!(s1.impact_revision, 1);
    assert!(
        eff1.iter()
            .any(|e| matches!(e, IncidentEffect::NotifyStateChange { .. }))
    );

    // Human ACK pauses reminders ONLY — does NOT alter condition_state or freshness (`R14-1`).
    let (s2, _) = apply_incident_action(
        &s1,
        IncidentAction {
            command_id: "cmd-ack".to_owned(),
            expected_version: 1,
            target: target(),
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::Ack,
        },
        2_000,
    )
    .unwrap();
    assert_eq!(s2.human_status, HumanStatus::Acknowledged);
    assert_eq!(s2.condition_state, ConditionState::Firing);
    assert_eq!(s2.ack_revision, 1);

    // Idempotent repeated command returns original state at that version with NO new effects (`C08-1`).
    let (s2_replay, eff_replay) = apply_incident_action(
        &s2,
        IncidentAction {
            command_id: "cmd-open".to_owned(),
            expected_version: 0,
            target: target(),
            actor: "rule-engine".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Open {
                impact: impact(ImpactSeverity::Minor, ConditionState::Firing, 1, 10),
                title: Some("Elevated warnings".to_owned()),
            },
        },
        9_999,
    )
    .unwrap();
    assert_eq!(s2_replay, s1);
    assert!(eff_replay.is_empty());

    // Stale expected_version returns 409 VersionConflict carrying current version (`C08-1`).
    assert!(matches!(
        apply_incident_action(
            &s2,
            IncidentAction {
                command_id: "cmd-stale".to_owned(),
                expected_version: 1,
                target: target(),
                actor: "alice".to_owned(),
                origin: ActionOrigin::Human,
                kind: IncidentActionKind::Assign {
                    owner: Some("bob".to_owned())
                },
            },
            3_000,
        ),
        Err(WorkflowError::Conflict {
            current_version: Some(2),
            ..
        })
    ));

    // Late impact event (epoch 1, seq 5 < 10) cannot overwrite newer trusted state (`D11-1`, `R12-1`).
    let (s3, _) = apply_incident_action(
        &s2,
        IncidentAction {
            command_id: "cmd-late".to_owned(),
            expected_version: 2,
            target: target(),
            actor: "rule-engine".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Impact {
                impact: impact(ImpactSeverity::Critical, ConditionState::Recovered, 1, 5),
            },
        },
        3_000,
    )
    .unwrap();
    assert_eq!(s3.severity, ImpactSeverity::Minor);
    assert_eq!(s3.condition_state, ConditionState::Firing);
    assert_eq!(s3.counted_late_commands.len(), 1);

    // Snooze > 7d default is rejected (`D11-5`); valid snooze suppresses delivery only and emits at most 1 update on expiry.
    assert!(matches!(
        apply_incident_action(
            &s3,
            IncidentAction {
                command_id: "cmd-snooze-too-long".to_owned(),
                expected_version: s3.version,
                target: target(),
                actor: "alice".to_owned(),
                origin: ActionOrigin::Human,
                kind: IncidentActionKind::Snooze {
                    scope: "inc-1".to_owned(),
                    reason: "maintenance".to_owned(),
                    until_ns: 4_000 + DEFAULT_MAX_WINDOW_NS + 1,
                    max_window_ns: None,
                },
            },
            4_000,
        ),
        Err(WorkflowError::Invalid(_))
    ));
    let (s4, _) = apply_incident_action(
        &s3,
        IncidentAction {
            command_id: "cmd-snooze".to_owned(),
            expected_version: s3.version,
            target: target(),
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::Snooze {
                scope: "inc-1".to_owned(),
                reason: "deploy window".to_owned(),
                until_ns: 10_000,
                max_window_ns: None,
            },
        },
        4_000,
    )
    .unwrap();
    assert!(s4.is_delivery_suppressed(5_000));
    // Severity escalation during snooze updates state & impact_revision, but suppresses delivery!
    let (s5, eff5) = apply_incident_action(
        &s4,
        IncidentAction {
            command_id: "cmd-esc".to_owned(),
            expected_version: s4.version,
            target: target(),
            actor: "rule-engine".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Impact {
                impact: impact(ImpactSeverity::Major, ConditionState::Firing, 1, 20),
            },
        },
        5_000,
    )
    .unwrap();
    assert_eq!(s5.severity, ImpactSeverity::Major);
    assert_eq!(s5.impact_revision, 2);
    assert!(
        !eff5
            .iter()
            .any(|e| matches!(e, IncidentEffect::NotifyStateChange { .. }))
    );

    // Expiry emits at most 1 current-state update.
    let (s6, eff6) = apply_incident_action(
        &s5,
        IncidentAction {
            command_id: "cmd-exp".to_owned(),
            expected_version: s5.version,
            target: target(),
            actor: "timer".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::ExpireWindows,
        },
        10_000,
    )
    .unwrap();
    assert_eq!(
        eff6.iter()
            .filter(|e| matches!(e, IncidentEffect::ExpiryCurrentStateUpdate { .. }))
            .count(),
        1
    );

    // Resolving human incident does NOT repair underlying firing condition (`R12-1`).
    let (s7, _) = apply_incident_action(
        &s6,
        IncidentAction {
            command_id: "cmd-resolve".to_owned(),
            expected_version: s6.version,
            target: target(),
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::Resolve {
                reason: "mitigated".to_owned(),
            },
        },
        11_000,
    )
    .unwrap();
    assert_eq!(s7.human_status, HumanStatus::Resolved);
    assert_eq!(s7.condition_state, ConditionState::Firing);

    // Timeline replay reproduces exact state.
    assert_eq!(replay_incident(&s7.timeline).unwrap(), s7);

    // Retired incident can NEVER be reopened (`O37-1`).
    let (s8, _) = apply_incident_action(
        &s7,
        IncidentAction {
            command_id: "cmd-retire".to_owned(),
            expected_version: s7.version,
            target: target(),
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::Retire {
                reason: "decommissioned".to_owned(),
            },
        },
        12_000,
    )
    .unwrap();
    assert!(matches!(
        apply_incident_action(
            &s8,
            IncidentAction {
                command_id: "cmd-reopen-retired".to_owned(),
                expected_version: s8.version,
                target: target(),
                actor: "alice".to_owned(),
                origin: ActionOrigin::Human,
                kind: IncidentActionKind::Reopen {
                    reason: "try reopen".to_owned()
                },
            },
            13_000,
        ),
        Err(WorkflowError::Conflict { .. })
    ));

    // Hard bounds (`O37-1`): 64 counted late commands, 4096 stubs/project, 8 MiB condition state.
    let mut late_st = s1.clone();
    for i in 0..MAX_COUNTED_LATE_COMMANDS {
        let (n, _) = apply_incident_action(
            &late_st,
            IncidentAction {
                command_id: format!("late-{i}"),
                expected_version: late_st.version,
                target: target(),
                actor: "rule-engine".to_owned(),
                origin: ActionOrigin::System,
                kind: IncidentActionKind::Impact {
                    impact: impact(ImpactSeverity::Minor, ConditionState::Firing, 1, 1),
                },
            },
            20_000 + i as i64,
        )
        .unwrap();
        late_st = n;
    }
    assert!(matches!(
        apply_incident_action(
            &late_st,
            IncidentAction {
                command_id: "late-overflow".to_owned(),
                expected_version: late_st.version,
                target: target(),
                actor: "rule-engine".to_owned(),
                origin: ActionOrigin::System,
                kind: IncidentActionKind::Impact {
                    impact: impact(ImpactSeverity::Minor, ConditionState::Firing, 1, 1),
                },
            },
            99_000,
        ),
        Err(WorkflowError::Quota(_))
    ));

    let mut pbook = ProjectIncidentBook::new();
    for i in 0..MAX_INCIDENT_STUBS_PER_PROJECT {
        let mut inc = s1.clone();
        inc.id = format!("inc-stub-{i}");
        pbook.put_incident(inc).unwrap();
    }
    let mut extra = s1.clone();
    extra.id = "inc-stub-overflow".to_owned();
    assert!(matches!(
        pbook.put_incident(extra),
        Err(WorkflowError::Quota(_))
    ));
    pbook
        .put_condition_state(
            "org-1",
            "proj-1",
            "c1",
            vec![0u8; MAX_CONDITION_STATE_BYTES],
        )
        .unwrap();
    assert!(matches!(
        pbook.put_condition_state("org-1", "proj-1", "c2", vec![1u8; 1]),
        Err(WorkflowError::Quota(_))
    ));
}

// obligation: C08-3, D11-3, D11-4, R13-1, R14-1, O30-1
#[test]
fn notification_policy_urgency_reminders_ack_escalation_digest_and_org_admin_destinations() {
    let mut cfg = NotificationPolicyConfig::default();
    cfg.critical_codes.insert("PAYMENTS_DOWN".to_owned());

    // 1. Missing denominator -> count-based queue entry, NEVER synthetic percentage (`D11-3`).
    let mut ids = BTreeSet::new();
    for i in 0..10 {
        ids.insert(format!("occ-{i}"));
    }
    let missing_denom = sp_workflow::notify::ErrorWindowEvidence {
        window_start_ns: 1_000,
        deduplicated_occurrence_ids: ids.clone(),
        total_operations: None,
        error_codes: BTreeSet::new(),
        qualifying_regression: false,
    };
    let ev_md = evaluate_error_urgency(&cfg, &missing_denom);
    assert_eq!(ev_md.tier, UrgencyTier::QueueDigest);
    assert_eq!(ev_md.basis, UrgencyBasis::MissingDenominatorCountOnly);
    assert_eq!(ev_md.computed_rate_bps, None);

    // 2. >=5% rate with >=20 ops and >=5 deduped occurrences -> Urgent (`D11-3`, `C08-3`).
    let mut five_ids = BTreeSet::new();
    for i in 0..5 {
        five_ids.insert(format!("o-{i}"));
    }
    let rate_urgent = sp_workflow::notify::ErrorWindowEvidence {
        window_start_ns: 1_000,
        deduplicated_occurrence_ids: five_ids,
        total_operations: Some(100), // 5% = 500 bps
        error_codes: BTreeSet::new(),
        qualifying_regression: false,
    };
    let ev_rate = evaluate_error_urgency(&cfg, &rate_urgent);
    assert_eq!(ev_rate.tier, UrgencyTier::Urgent);
    assert_eq!(ev_rate.basis, UrgencyBasis::RateThreshold);
    assert_eq!(ev_rate.computed_rate_bps, Some(500));

    // 3. Critical code -> Urgent regardless of ops count.
    let mut crit_codes = BTreeSet::new();
    crit_codes.insert("PAYMENTS_DOWN".to_owned());
    let crit_ev = sp_workflow::notify::ErrorWindowEvidence {
        window_start_ns: 1_000,
        deduplicated_occurrence_ids: BTreeSet::from(["single-1".to_owned()]),
        total_operations: Some(10_000),
        error_codes: crit_codes,
        qualifying_regression: false,
    };
    assert_eq!(
        evaluate_error_urgency(&cfg, &crit_ev).basis,
        UrgencyBasis::CriticalCode
    );

    // 4. Delivery lifecycle: 1 opening, 15m reminder, hourly reminder, ACK stops reminders only,
    //    worse impact re-notifies despite ACK, 1 recovery update (`D11-4`, `R14-1`).
    let rcpts = vec!["dest-1".to_owned()];
    let p0 = NotificationPolicyState::new("org-1", "pol-1", "inc-1");
    let t0 = 1_000_000_000_000i64;
    let (p1, i1) = decide_notification_policy(
        &p0,
        &cfg,
        &rcpts,
        PolicyInput::UrgentOpened {
            impact_revision: 1,
            severity: ImpactSeverity::Major,
            cursor_index: 10,
        },
        t0,
    )
    .unwrap();
    assert_eq!(i1.len(), 1);
    assert_eq!(i1[0].key.delivery_kind, DeliveryKind::Opening);

    // First reminder at +15m
    let (p2, i2) = decide_notification_policy(
        &p1,
        &cfg,
        &rcpts,
        PolicyInput::ReminderTick,
        t0 + DEFAULT_FIRST_REMINDER_NS,
    )
    .unwrap();
    assert_eq!(i2.len(), 1);
    assert_eq!(i2[0].key.delivery_kind, DeliveryKind::Reminder);
    assert_eq!(
        p2.next_reminder_ns,
        Some(t0 + DEFAULT_FIRST_REMINDER_NS + DEFAULT_REMINDER_EVERY_NS)
    );

    // ACK suppresses reminders only
    let (p3, i3) = decide_notification_policy(
        &p2,
        &cfg,
        &rcpts,
        PolicyInput::Acknowledged,
        t0 + DEFAULT_FIRST_REMINDER_NS + 1_000,
    )
    .unwrap();
    assert!(i3.is_empty());
    let (p4, i4) = decide_notification_policy(
        &p3,
        &cfg,
        &rcpts,
        PolicyInput::ReminderTick,
        t0 + DEFAULT_FIRST_REMINDER_NS + DEFAULT_REMINDER_EVERY_NS + 10_000,
    )
    .unwrap();
    assert!(i4.is_empty(), "ACK must suppress reminders");

    // Worse impact (Major -> Critical) re-notifies DESPITE ACK!
    let (p5, i5) = decide_notification_policy(
        &p4,
        &cfg,
        &rcpts,
        PolicyInput::ImpactEscalated {
            impact_revision: 2,
            severity: ImpactSeverity::Critical,
            cursor_index: 20,
        },
        t0 + DEFAULT_FIRST_REMINDER_NS + 20_000,
    )
    .unwrap();
    assert_eq!(i5.len(), 1);
    assert_eq!(i5[0].key.delivery_kind, DeliveryKind::Escalation);

    // Recovery emits exactly 1 recovery update.
    let (p6, i6) = decide_notification_policy(
        &p5,
        &cfg,
        &rcpts,
        PolicyInput::Recovered {
            impact_revision: 3,
            cursor_index: 30,
        },
        t0 + DEFAULT_FIRST_REMINDER_NS + 30_000,
    )
    .unwrap();
    assert_eq!(i6.len(), 1);
    assert_eq!(i6[0].key.delivery_kind, DeliveryKind::Recovery);

    // Missing channels produce visible failure records (`C08-3`).
    let (p_miss, i_miss) = decide_notification_policy(
        &p0,
        &cfg,
        &[],
        PolicyInput::UrgentOpened {
            impact_revision: 1,
            severity: ImpactSeverity::Critical,
            cursor_index: 1,
        },
        t0,
    )
    .unwrap();
    assert!(i_miss.is_empty());
    assert_eq!(p_miss.missing_channel_failures.len(), 1);
    assert_eq!(p6.last_cursor_index, 30);

    // 5. Recipient-zone 09:00 digest via sp_model::timezone (`C08-3`).
    // 2024-03-10 06:00:00Z is 01:00 EST in America/New_York; DST springs forward at 07:00Z,
    // so 09:00 EDT is 13:00:00Z (1710075600)!
    let before_dst_ns = 1_710_050_400i64 * 1_000_000_000; // 2024-03-10T06:00:00Z
    let digest_ns = next_digest_ns(before_dst_ns, "America/New_York").unwrap();
    assert_eq!(digest_ns, 1_710_075_600i64 * 1_000_000_000);

    // 6. Org-admin required to save notification destinations (`O30-1`).
    let mut reg = DestinationRegistry::new();
    let dest = Destination {
        id: "d-1".to_owned(),
        org_id: "org-1".to_owned(),
        channel: ChannelKind::Webhook,
        target: "https://hooks.example.test/alerts".to_owned(),
        enabled: true,
        recipient_zone: Some("America/New_York".to_owned()),
        subscribed_events: vec![EventName::IncidentOpened],
    };
    assert!(matches!(
        reg.save_destination(false, "org-1", dest.clone()),
        Err(WorkflowError::Forbidden(_))
    ));
    reg.save_destination(true, "org-1", dest).unwrap();
    assert_eq!(reg.list_org("org-1").len(), 1);
}

// obligation: C05-7, C08-2, C08-4, D7.2-5, D11-6, O36-1, O85-2, O93-1
#[test]
fn outbox_fencing_unknown_visibility_retry_budget_hmac_ssrf_and_sp_sim_campaign() {
    let lease1 = FenceLease {
        group_id: "ctl-1".to_owned(),
        term: 1,
        worker_id: "w1".to_owned(),
    };
    let mut outbox = OutboxCore::new(lease1.clone(), DEFAULT_LEASE_TTL_NS).unwrap();

    let key = IntentKey {
        org_id: "org-1".to_owned(),
        policy_id: "pol-1".to_owned(),
        entity_id: "inc-1".to_owned(),
        impact_rev: 1,
        delivery_kind: DeliveryKind::Opening,
        recipient: "dest-1".to_owned(),
        ordinal: 1,
    };
    let intent = OutboxIntent {
        key: key.clone(),
        payload: serde_json::json!({"sev":"critical"}),
        eligible_at_ns: 10_000_000_000,
    };

    // Atomic submit of policy state + cursor checkpoint + intent (`C05-7`), idempotent on retry.
    let mut pstate = NotificationPolicyState::new("org-1", "pol-1", "inc-1");
    pstate.version = 1;
    pstate.last_cursor_index = 42;
    let ids = outbox
        .submit_atomic(&lease1, 0, pstate.clone(), vec![intent.clone()])
        .unwrap();
    assert_eq!(ids.len(), 1);
    let delivery_id = ids[0].clone();
    // Re-enqueueing same intent key never creates duplicate delivery!
    let ids2 = outbox.enqueue_intents(&lease1, vec![intent]).unwrap();
    assert_eq!(ids2[0], delivery_id);
    assert_eq!(outbox.list_deliveries("org-1", None).len(), 1);

    // Claim under term 1, then advance leadership to term 2 -> deposed worker w1 CANNOT complete (`D7.2-5`).
    let claimed = outbox.claim(&lease1, "org-1", 10_000_000_000, 10).unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].attempts, 1);

    let lease2 = FenceLease {
        group_id: "ctl-1".to_owned(),
        term: 2,
        worker_id: "w2".to_owned(),
    };
    outbox.advance_leader(lease2.clone()).unwrap();
    assert!(matches!(
        outbox.complete(
            &lease1,
            &delivery_id,
            1,
            DeliveryOutcome::Accepted { provider_id: None },
            11_000_000_000,
        ),
        Err(WorkflowError::Stale(_))
    ));

    // Lease expires; new leader w2 re-claims (attempt 2, same delivery_id), receives HTTP 408/5xx -> Retry (`O36-1`).
    let after_ttl = 10_000_000_000 + DEFAULT_LEASE_TTL_NS + 1;
    let claimed2 = outbox.claim(&lease2, "org-1", after_ttl, 10).unwrap();
    assert_eq!(claimed2.len(), 1);
    assert_eq!(claimed2[0].delivery_id, delivery_id);
    assert_eq!(claimed2[0].attempts, 2);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("retry-after", HeaderValue::from_static("30"));
    let out_408 = classify_http_outcome(StatusCode::REQUEST_TIMEOUT, &hdrs, None);
    assert!(matches!(
        out_408,
        DeliveryOutcome::Retry {
            retry_after_ns: Some(30_000_000_000),
            ..
        }
    ));
    let out_302 = classify_http_outcome(StatusCode::FOUND, &HeaderMap::new(), None);
    assert_eq!(
        out_302,
        DeliveryOutcome::Terminal {
            code: "redirect_refused".to_owned()
        }
    );

    let rec_retry = outbox
        .complete(&lease2, &delivery_id, 2, out_408, after_ttl + 1_000)
        .unwrap();
    assert_eq!(rec_retry.phase, DeliveryPhase::Pending);
    assert_eq!(rec_retry.delivery_id, delivery_id);
    let delay = compute_retry_delay_ns(&delivery_id, 2, Some(30_000_000_000));
    assert!((MIN_RETRY_BACKOFF_NS..=MAX_RETRY_BACKOFF_NS).contains(&delay));
    assert!(delay >= 30_000_000_000);

    // Next attempt returns Unknown -> stays permanently visible keeping exact same delivery_id (`C08-2`).
    let t_unk = rec_retry.next_eligible_ns;
    let claimed3 = outbox.claim(&lease2, "org-1", t_unk, 10).unwrap();
    assert_eq!(claimed3[0].attempts, 3);
    let rec_unk = outbox
        .complete(
            &lease2,
            &delivery_id,
            3,
            DeliveryOutcome::Unknown {
                code: "transport_after_write".to_owned(),
            },
            t_unk + 1_000,
        )
        .unwrap();
    assert_eq!(rec_unk.phase, DeliveryPhase::Unknown);
    assert_eq!(rec_unk.delivery_id, delivery_id);
    assert_eq!(
        outbox
            .list_deliveries("org-1", Some(DeliveryPhase::Unknown))
            .len(),
        1
    );

    // Webhook HMAC-SHA256 sign/verify + 5-minute freshness window (`C08-4`).
    let secret = b"super-secret-webhook-key-32bytes!";
    let body = br#"{"event":"incident.opened"}"#;
    let ts = 1_700_000_000i64;
    let sig = sign_webhook(secret, ts, &delivery_id, body).unwrap();
    verify_webhook_signature(secret, &sig, ts, ts + 60, &delivery_id, body).unwrap();
    // Tampered body rejected
    assert!(verify_webhook_signature(secret, &sig, ts, ts + 60, &delivery_id, b"{}").is_err());
    // Stale > 5m rejected
    assert!(matches!(
        verify_webhook_signature(
            secret,
            &sig,
            ts,
            ts + WEBHOOK_REPLAY_WINDOW_SECS + 1,
            &delivery_id,
            body
        ),
        Err(WorkflowError::Stale(_))
    ));

    // Event webhooks derived from committed transitions carry distinct delivery_ids (`O93-1`).
    let eps = vec![
        Destination {
            id: "ep-a".to_owned(),
            org_id: "org-1".to_owned(),
            channel: ChannelKind::EventWebhook,
            target: "https://a.example.test/hook".to_owned(),
            enabled: true,
            recipient_zone: None,
            subscribed_events: vec![EventName::IncidentOpened],
        },
        Destination {
            id: "ep-b".to_owned(),
            org_id: "org-1".to_owned(),
            channel: ChannelKind::EventWebhook,
            target: "https://b.example.test/hook".to_owned(),
            enabled: true,
            recipient_zone: None,
            subscribed_events: vec![EventName::IncidentOpened],
        },
    ];
    let ev_intents = derive_event_webhook_intents(
        &CommittedTransition {
            org_id: "org-1".to_owned(),
            project_id: "proj-1".to_owned(),
            entity_id: "inc-1".to_owned(),
            event: EventName::IncidentOpened,
            committed_revision: 1,
            occurred_at_ns: 1000,
        },
        &eps,
    );
    assert_eq!(ev_intents.len(), 2);
    assert_ne!(
        ev_intents[0].key.delivery_id(),
        ev_intents[1].key.delivery_id()
    );

    // SSRF egress policy & provider constructors block private/loopback/metadata addresses (`C08-4`).
    let tls_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let dialer = EgressDialer::new(
        EgressPolicy::strict_https(),
        tls_cfg,
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(
        dialer
            .validate_url("https://169.254.169.254/latest/meta-data")
            .is_err()
    );
    assert!(dialer.validate_url("https://127.0.0.1/hook").is_err());
    assert!(
        dialer
            .validate_url("http://hooks.example.test/hook")
            .is_err()
    );
    assert!(
        dialer
            .validate_url("https://hooks.example.test/hook")
            .is_ok()
    );
    assert!(!EgressPolicy::strict_https().is_ip_allowed("10.0.0.5".parse::<IpAddr>().unwrap()));

    let _tg = TelegramSender::new(dialer.clone(), Some("https://api.telegram.org")).unwrap();
    let _smtp = SmtpSender::new(
        SmtpConfig {
            host: "smtp.example.test".to_owned(),
            port: 587,
            tls_mode: SmtpTlsMode::StartTls,
            auth_mode: SmtpAuthMode::Plain,
            from_addr: "alerts@example.test".to_owned(),
            username: "mailer".to_owned(),
            local_ehlo: "soundpost.example.test".to_owned(),
        },
        dialer.clone(),
    )
    .unwrap();
    let _gl = GitLabClient::new("https://gitlab.example.test", "glpat-1234567890", dialer).unwrap();
    assert_eq!(
        encode_project_path("team/sub/repo").unwrap(),
        "team%2Fsub%2Frepo"
    );
    assert_eq!(
        issue_marker("org-1", "incident", "inc-1"),
        "soundpost-link:org-1:incident:inc-1"
    );

    // Deterministic sp-sim randomized fencing + crash + retry-budget exhaustion campaign (`O110-9`, `D7.2-5`).
    for seed_val in 1..=32u64 {
        let mut rng = SimRng::new(Seed(seed_val));
        let mut sim_lease = FenceLease {
            group_id: "g-sim".to_owned(),
            term: 1,
            worker_id: "w0".to_owned(),
        };
        let mut sim_outbox = OutboxCore::new(sim_lease.clone(), DEFAULT_LEASE_TTL_NS).unwrap();
        let mut now_ns = 1_000_000_000_000i64;
        let sim_key = IntentKey {
            org_id: "org-sim".to_owned(),
            policy_id: "p-sim".to_owned(),
            entity_id: format!("e-{seed_val}"),
            impact_rev: 1,
            delivery_kind: DeliveryKind::Opening,
            recipient: "r-sim".to_owned(),
            ordinal: 1,
        };
        let sim_id = sim_outbox
            .enqueue_intents(
                &sim_lease,
                vec![OutboxIntent {
                    key: sim_key,
                    payload: serde_json::json!({}),
                    eligible_at_ns: now_ns,
                }],
            )
            .unwrap()[0]
            .clone();

        for _step in 0..40 {
            let roll = rng.next_u64() % 10;
            if roll < 2 {
                // Advance leadership; ensure old lease cannot complete.
                let prev_lease = sim_lease.clone();
                sim_lease = FenceLease {
                    group_id: "g-sim".to_owned(),
                    term: sim_lease.term + 1,
                    worker_id: format!("w{}", sim_lease.term % 3),
                };
                sim_outbox.advance_leader(sim_lease.clone()).unwrap();
                assert!(
                    sim_outbox
                        .complete(
                            &prev_lease,
                            &sim_id,
                            1,
                            DeliveryOutcome::Accepted { provider_id: None },
                            now_ns
                        )
                        .is_err()
                );
            } else if roll < 4 {
                // Lease expires -> reclaim
                now_ns += DEFAULT_LEASE_TTL_NS + 1_000;
                sim_outbox.expire_leases(now_ns);
            } else {
                now_ns += MAX_RETRY_BACKOFF_NS + 1_000;
                if let Ok(batch) = sim_outbox.claim(&sim_lease, "org-sim", now_ns, 4)
                    && let Some(d) = batch.first()
                {
                    let outcome = match rng.next_u64() % 4 {
                        0 => DeliveryOutcome::Accepted {
                            provider_id: Some("ok".to_owned()),
                        },
                        1 => DeliveryOutcome::Unknown {
                            code: "ambig".to_owned(),
                        },
                        _ => DeliveryOutcome::Retry {
                            code: "http_503".to_owned(),
                            retry_after_ns: None,
                        },
                    };
                    let _ = sim_outbox.complete(
                        &sim_lease,
                        &d.delivery_id,
                        d.attempts,
                        outcome,
                        now_ns + 100,
                    );
                }
            }
            let rec = sim_outbox.get_delivery(&sim_id).unwrap();
            assert!(rec.attempts <= MAX_RETRY_ATTEMPTS);
            assert_eq!(rec.delivery_id, sim_id);
        }
    }
}

// obligation: O9-1, O11-1, O17-1, O92-1, O93-1
// pending Task 4.6: D4-7
#[test]
fn service_health_exports_epoch_fencing_and_console_helpers() {
    // 1. Node readiness evaluation
    let ready_in = NodeHealthInput {
        started: true,
        startup_hold: false,
        restore_pending: false,
        schema_status: SchemaStatus::Current,
        sync_failed: false,
        has_quorum: true,
        apply_lag: 0,
        max_apply_lag: 100,
        policy_stale: false,
        disk_status: DiskStatus::Ok,
        version: "0.1.0".to_owned(),
        applied_index: 50,
        role: NodeRole::Leader,
        leader: 1,
        term: 3,
    };
    assert!(evaluate_readiness(&ready_in).ready);
    let mut unready_in = ready_in.clone();
    unready_in.restore_pending = true;
    assert_eq!(
        evaluate_readiness(&unready_in).reason,
        Some(UnreadyReason::RestorePending)
    );

    // 2. Service health derived strictly from active source policies (`O9-1`), linked rules (`O17-1`),
    //    and revoked sources remain readable while rejecting new ingest (`O11-1`).
    let sources = vec![
        SourcePolicyResource {
            source_id: "src-active".to_owned(),
            org_id: "org-1".to_owned(),
            project_id: "proj-1".to_owned(),
            lifecycle: SourceLifecycle::Active,
            service: "api".to_owned(),
            environment: "prod".to_owned(),
        },
        SourcePolicyResource {
            source_id: "src-revoked".to_owned(),
            org_id: "org-1".to_owned(),
            project_id: "proj-1".to_owned(),
            lifecycle: SourceLifecycle::Revoked,
            service: "legacy-worker".to_owned(),
            environment: "prod".to_owned(),
        },
    ];
    let rv = source_read_view(&sources[1]);
    assert!(!rv.accepts_new_data);
    assert!(rv.existing_data_readable);

    let conditions = vec![
        // Unlinked condition must NOT affect `api`!
        StoredRuleCondition {
            condition_id: "c-other".to_owned(),
            rule_id: "r-1".to_owned(),
            org_id: "org-1".to_owned(),
            project_id: "proj-1".to_owned(),
            state: ConditionState::Firing,
            severity: ImpactSeverity::Critical,
            linked_services: vec!["payments".to_owned()],
        },
    ];
    let health_clean = derive_service_health("org-1", "proj-1", &sources, &conditions, &[]);
    assert_eq!(health_clean.len(), 1, "only active source services appear");
    assert_eq!(health_clean[0].service, "api");
    assert_eq!(health_clean[0].status, ServiceHealthStatus::Healthy);

    // Linking an incident to `api` degrades/criticalizes `api`.
    let (mut inc, _) = apply_incident_action(
        &IncidentState::default(),
        IncidentAction {
            command_id: "c-open-api".to_owned(),
            expected_version: 0,
            target: target(),
            actor: "rule-engine".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Open {
                impact: impact(ImpactSeverity::Critical, ConditionState::Firing, 1, 1),
                title: Some("API down".to_owned()),
            },
        },
        1_000,
    )
    .unwrap();
    inc.links.push(EntityLink {
        kind: LinkKind::Service,
        id: "api".to_owned(),
    });
    let health_crit =
        derive_service_health("org-1", "proj-1", &sources, &conditions, &[inc.clone()]);
    assert_eq!(health_crit[0].status, ServiceHealthStatus::Critical);

    // 3. Exports cache keying & epoch fencing (`D4-7`).
    let fp_basic = visibility_fingerprint("org-1", &["proj-1"], &[]);
    let fp_restricted = visibility_fingerprint("org-1", &["proj-1"], &["raw-src-1"]);
    assert_ne!(
        fp_basic, fp_restricted,
        "shared project actions alone must NEVER share a restricted-source cache"
    );
    let mut mgr = ExportManager::new(ExportLimits::default()).unwrap();
    let req = ExportRequest {
        org_id: "org-1".to_owned(),
        project_id: "proj-1".to_owned(),
        principal_id: "alice".to_owned(),
        signal: "logs".to_owned(),
        restricted_source: Some("raw-src-1".to_owned()),
        start_ns: 100,
        end_ns: 200,
    };
    let ep1 = OrgEpochSnapshot {
        policy_epoch: 5,
        delete_generation: 2,
    };
    let grant = mgr
        .create_export(&req, fp_restricted, ep1, b"hello export payload", 1_000)
        .unwrap();
    let chunk = mgr
        .read_chunk(&grant.export_id, "org-1", fp_restricted, ep1, 0, 1_100)
        .unwrap();
    assert_eq!(chunk.data, b"hello export payload");
    assert!(chunk.last);
    // Principal without restricted-source grant cannot read or hit cache.
    assert!(
        mgr.lookup_cached("org-1", fp_basic, ep1, req.selector_hash(), 1_100)
            .is_none()
    );
    assert!(matches!(
        mgr.read_chunk(&grant.export_id, "org-1", fp_basic, ep1, 0, 1_100),
        Err(WorkflowError::NotFound(_))
    ));
    // Stale policy epoch or delete generation is rejected before chunk release (`D4-7`).
    let ep_stale = OrgEpochSnapshot {
        policy_epoch: 6,
        delete_generation: 2,
    };
    assert!(matches!(
        mgr.read_chunk(&grant.export_id, "org-1", fp_restricted, ep_stale, 0, 1_100),
        Err(WorkflowError::Stale(_))
    ));

    // 4. Console Markdown mention escaping (`O93-1`), RED metrics & search (`O92-1`).
    assert_eq!(
        escape_markdown_mentions("cc @alice and @oncall-team, email ops@example.test"),
        "cc \\@alice and \\@oncall-team, email ops@example.test"
    );
    let red = compute_service_red_metrics(
        "api",
        10_000_000_000,
        &[
            RequestObservation {
                duration_ns: 10_000_000,
                is_error: false,
            },
            RequestObservation {
                duration_ns: 50_000_000,
                is_error: false,
            },
            RequestObservation {
                duration_ns: 200_000_000,
                is_error: true,
            },
            RequestObservation {
                duration_ns: 500_000_000,
                is_error: false,
            },
        ],
    );
    assert_eq!(red.total_requests, 4);
    assert_eq!(red.error_requests, 1);
    assert!((red.error_rate - 0.25).abs() < 1e-9);
    assert_eq!(red.p99_ns, 500_000_000);

    let inc_list = [inc];
    let found_inc = search_incidents(
        &inc_list,
        &IncidentSearchQuery {
            status: Some(HumanStatus::Open),
            owner: None,
            query: Some("api".to_owned()),
            limit: 10,
        },
    );
    assert_eq!(found_inc.len(), 1);
    assert!(search_issues(&[], &IssueSearchQuery::default()).is_empty());
}

fn sim_outbox_fencing_and_lifecycle_journal(world: &mut World<()>) -> Result<(), String> {
    let seed_val = world.seed().0;
    let trace = world.trace().clone();
    let rng = world.rng();
    let mut sim_lease = FenceLease {
        group_id: "g-sim".to_owned(),
        term: 1,
        worker_id: "w0".to_owned(),
    };
    let mut sim_outbox = OutboxCore::new(sim_lease.clone(), DEFAULT_LEASE_TTL_NS)
        .map_err(|e| format!("outbox new: {e}"))?;
    let mut now_ns = 1_000_000_000_000i64;
    let sim_key = IntentKey {
        org_id: "org-sim".to_owned(),
        policy_id: "p-sim".to_owned(),
        entity_id: format!("e-{seed_val}"),
        impact_rev: 1,
        delivery_kind: DeliveryKind::Opening,
        recipient: "r-sim".to_owned(),
        ordinal: 1,
    };
    let mut pstate = NotificationPolicyState::new("org-sim", "p-sim", &format!("e-{seed_val}"));
    pstate.version = 1;
    pstate.last_cursor_index = 1 + (rng.next_u64() % 100);
    let intent = OutboxIntent {
        key: sim_key,
        payload: serde_json::json!({"seed": seed_val}),
        eligible_at_ns: now_ns,
    };
    let sim_id = sim_outbox
        .submit_atomic(&sim_lease, 0, pstate, vec![intent.clone()])
        .map_err(|e| format!("submit_atomic: {e}"))?[0]
        .clone();
    // Idempotent duplicate submit returns exact same delivery_id.
    let dup_id = sim_outbox
        .enqueue_intents(&sim_lease, vec![intent])
        .map_err(|e| format!("enqueue dup: {e}"))?[0]
        .clone();
    if dup_id != sim_id {
        return Err(format!(
            "duplicate submit created new id: {dup_id} != {sim_id}"
        ));
    }
    trace.event("outbox", format_args!("submit seed={seed_val} id={sim_id}"));

    // Track genuinely in-flight worker claims `(claim_lease, attempt, provider_accepted_on_wire)`
    // across steps so leadership changes and lease expirations hit active `Claimed` deliveries!
    let mut in_flight: Vec<(FenceLease, u32, bool)> = Vec::new();
    let mut terminal_phase: Option<DeliveryPhase> = None;
    let mut provider_deliveries: u32 = 0;

    for step in 0..48u32 {
        let roll = rng.next_u64() % 10;
        if roll < 2 {
            // Leader change advances monotonic fence term while any in-flight worker still holds its old lease.
            sim_lease = FenceLease {
                group_id: "g-sim".to_owned(),
                term: sim_lease.term + 1,
                worker_id: format!("w{}", sim_lease.term % 3),
            };
            sim_outbox
                .advance_leader(sim_lease.clone())
                .map_err(|e| format!("advance_leader: {e}"))?;
            trace.event(
                "outbox",
                format_args!(
                    "step={step} elect term={} worker={}",
                    sim_lease.term, sim_lease.worker_id
                ),
            );
        } else if roll < 4 {
            // Lease expiration reclaims genuinely in-flight `Claimed` deliveries back to `Pending`/`Terminal`.
            now_ns += DEFAULT_LEASE_TTL_NS + 1_000;
            let expired = sim_outbox.expire_leases(now_ns);
            trace.event(
                "outbox",
                format_args!("step={step} expire_leases reclaimed={expired}"),
            );
        } else if roll < 7 {
            // Active leader claims a due pending delivery and leaves it in-flight for future steps.
            now_ns += MAX_RETRY_BACKOFF_NS + 1_000;
            if let Ok(batch) = sim_outbox.claim(&sim_lease, "org-sim", now_ns, 4)
                && let Some(d) = batch.first()
            {
                if terminal_phase.is_some() {
                    return Err(format!(
                        "terminal/unknown delivery {:?} was re-claimed at step {step}",
                        terminal_phase
                    ));
                }
                let accepted_on_wire = rng.next_u64().is_multiple_of(3);
                if accepted_on_wire {
                    provider_deliveries += 1;
                }
                in_flight.push((sim_lease.clone(), d.attempts, accepted_on_wire));
                trace.event(
                    "outbox",
                    format_args!(
                        "step={step} claim term={} attempt={} wire_accept={accepted_on_wire}",
                        sim_lease.term, d.attempts
                    ),
                );
            }
        } else if !in_flight.is_empty() {
            // Pick one in-flight worker (possibly deposed or expired!) to attempt completion.
            let idx = usize::try_from(rng.next_u64() % (in_flight.len() as u64)).unwrap_or(0);
            let (worker_lease, attempt, accepted_on_wire) = in_flight.remove(idx);
            let is_deposed =
                worker_lease.term < sim_lease.term || worker_lease.worker_id != sim_lease.worker_id;
            let outcome = if accepted_on_wire && rng.next_u64().is_multiple_of(2) {
                DeliveryOutcome::Accepted {
                    provider_id: Some(format!("prov-{attempt}")),
                }
            } else {
                match rng.next_u64() % 5 {
                    0 => DeliveryOutcome::Accepted {
                        provider_id: Some(format!("ok-{attempt}")),
                    },
                    1 => DeliveryOutcome::Unknown {
                        code: "ambig".to_owned(),
                    },
                    2 => DeliveryOutcome::Terminal {
                        code: "http_400".to_owned(),
                    },
                    _ => DeliveryOutcome::Retry {
                        code: "http_503".to_owned(),
                        retry_after_ns: None,
                    },
                }
            };
            let res = sim_outbox.complete(&worker_lease, &sim_id, attempt, outcome, now_ns + 100);
            if is_deposed && res.is_ok() {
                return Err(format!(
                    "deposed worker term={} completed under active term={}",
                    worker_lease.term, sim_lease.term
                ));
            }
            match res {
                Ok(rec) => {
                    trace.event(
                        "outbox",
                        format_args!(
                            "step={step} complete ok term={} attempt={} phase={:?}",
                            worker_lease.term, attempt, rec.phase
                        ),
                    );
                    if matches!(
                        rec.phase,
                        DeliveryPhase::Accepted | DeliveryPhase::Terminal | DeliveryPhase::Unknown
                    ) {
                        terminal_phase.get_or_insert(rec.phase);
                    }
                }
                Err(_) => {
                    trace.event(
                        "outbox",
                        format_args!(
                            "step={step} complete fenced term={} attempt={} deposed={is_deposed}",
                            worker_lease.term, attempt
                        ),
                    );
                }
            }
        }

        let rec = sim_outbox
            .get_delivery(&sim_id)
            .ok_or_else(|| "delivery vanished from outbox".to_owned())?;
        if rec.attempts > MAX_RETRY_ATTEMPTS {
            return Err(format!("attempts {} exceeded max", rec.attempts));
        }
        if rec.delivery_id != sim_id {
            return Err("delivery_id mutated".to_owned());
        }
        if let Some(locked) = terminal_phase
            && rec.phase != locked
        {
            return Err(format!(
                "immutable phase {locked:?} transitioned to {:?}",
                rec.phase
            ));
        }
    }
    trace.event(
        "outbox",
        format_args!("done provider_deliveries={provider_deliveries} terminal={terminal_phase:?}"),
    );

    // Lifecycle evidence 90-day journal gap + backpressure invariant (`D12-9`, `C05-7`).
    let mut journal = LifecycleEvidenceJournal::new();
    let t0 = 1_000_000i64;
    let total = 2 + (rng.next_u64() % 5);
    for idx in 1..=total {
        journal
            .append("grp-sim", idx, t0)
            .map_err(|e| format!("journal append {idx}: {e}"))?;
    }
    journal.checkpoint_processed("grp-sim", 1);
    let after_90d = t0 + i64::from(LIFECYCLE_JOURNAL_DAYS) * NS_PER_DAY;
    if journal
        .expire_with_gap(after_90d, "journal_90d_expiry", |_| {
            Err(WorkflowError::Unavailable("control_down"))
        })
        .is_ok()
    {
        return Err("uncommittable gap must fail".to_owned());
    }
    if !journal.backpressure_active() {
        return Err("backpressure must activate on uncommittable gap".to_owned());
    }
    let pruned = journal
        .expire_with_gap(after_90d, "journal_90d_expiry", |_| Ok(()))
        .map_err(|e| format!("expire_with_gap commit: {e}"))?;
    if pruned != usize::try_from(total - 1).unwrap_or(0) || journal.backpressure_active() {
        return Err("committed gap must prune held entries and clear backpressure".to_owned());
    }
    trace.event(
        "journal",
        format_args!("total={total} pruned={pruned} backpressure=false"),
    );
    Ok(())
}

// obligation: C05-7, C08-2, D7.2-5, D11-6, D12-9, O110-9 kind=sim suite=workflow-outbox-sim
#[test]
fn outbox_fencing_and_lifecycle_journal_sim_campaign() {
    let suite = Suite::new(
        "workflow-outbox-sim",
        sim_outbox_fencing_and_lifecycle_journal,
    );
    if std::env::var_os("SP_SIM_CAMPAIGN").is_none() {
        sim::check_deterministic(&suite, 0).expect("workflow-outbox-sim must be deterministic");
    }
    sim::evidence(&suite, 0..16);
}
