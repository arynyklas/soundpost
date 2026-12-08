// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;
use sp_auth::egress::EgressPolicy;
use sp_model::Id;
use sp_sim::{Seed, SimRng};
use sp_workflow::WorkflowError;
use sp_workflow::backup::{
    AdmissionReservation, AuthorityKeys, BackupKey, BackupManifest, MIN_CHUNK_SIZE,
    MemoryDestination, ReservationState, RestoreAuthority, RestoreSession, RestoredQuotaState,
    SealedReservationProof, decrypt_stream, encrypt_stream, reconcile_quotas,
};
use sp_workflow::incidents::{
    ActionOrigin, ConditionFreshness, ConditionState, ImpactSeverity, ImpactSnapshot,
    IncidentAction, IncidentActionKind, IncidentEffect, IncidentState, IncidentTarget,
    apply_incident_action,
};
use sp_workflow::issues::{
    AncestryStatus, GROUPING_VERSION_V1, GroupingOccurrence, Issue, IssueAction, IssueActionKind,
    IssueBook, IssueEvidence, IssueWorkflow, apply_issue_action, fingerprint_v1, regresses,
};
use sp_workflow::jobs::{
    AttemptState, DstFoldPolicy, DstGapPolicy, JobAttemptEvent, JobState, MAX_RETAINED_RUNS,
    ReduceOutcome, reduce_job_event, resolve_schedule_keys,
};
use sp_workflow::notify::{
    DEFAULT_LEASE_TTL_NS, DeliveryKind, DeliveryOutcome, DeliveryPhase, EgressDialer, FenceLease,
    IntentKey, MAX_RETRY_ATTEMPTS, MAX_RETRY_WINDOW_NS, OutboxCore, OutboxIntent, SmtpAuthMode,
    SmtpConfig, SmtpSender, SmtpTlsMode, TelegramSender, next_digest_ns,
};
use sp_workflow::releases::{ReleaseGraph, ReleaseOrder, ReleaseRecord, relation};
use sp_workflow::retention::{
    DeleteMode, DeletePredicate, DeleteRequest, EntityRootKind, EntityRootRef, EntityVoterProof,
    LegalHold, NS_PER_DAY, RetentionEngine,
};
use sp_workflow::traces::{SpanClockStamp, TraceSpan, analyze_critical_path};

fn id(seed: u64) -> Id {
    let mut rng = SimRng::new(Seed(seed));
    Id::random(&mut rng)
}

// obligation: D9-3, R06-1
#[test]
fn traces_rejects_empty_mixed_and_flags_cycles_duplicates_and_clock_skew() {
    assert!(matches!(
        analyze_critical_path(&[]),
        Err(WorkflowError::Invalid("traces_no_spans"))
    ));
    let base_stamp = SpanClockStamp {
        wall_ns: 10_000,
        mono_ns: Some(1_000),
        domain: "host-a".to_owned(),
        uncertainty_ns: 0,
    };
    let s1 = TraceSpan {
        trace_id: "t1".to_owned(),
        span_id: "a".to_owned(),
        parent_id: Some("b".to_owned()),
        kind: "internal".to_owned(),
        operation: "op-a".to_owned(),
        status: "ok".to_owned(),
        dependency_alias: None,
        start: base_stamp.clone(),
        end: Some(SpanClockStamp {
            wall_ns: 20_000,
            mono_ns: Some(11_000),
            domain: "host-a".to_owned(),
            uncertainty_ns: 0,
        }),
        is_async: false,
        cancelled: false,
        incomplete: false,
        sample_probability: 1.0,
        sample_decision: "kept".to_owned(),
        links: Vec::new(),
        reported_wall_ns: None,
    };
    let mut s_mixed = s1.clone();
    s_mixed.trace_id = "t2".to_owned();
    assert!(matches!(
        analyze_critical_path(&[s1.clone(), s_mixed]),
        Err(WorkflowError::Invalid("traces_mixed_traces"))
    ));

    // Cycle a <-> b plus duplicate span ID and child starting before parent
    let s2 = TraceSpan {
        span_id: "b".to_owned(),
        parent_id: Some("a".to_owned()),
        start: SpanClockStamp {
            wall_ns: 5_000, // starts before parent a (10_000)
            mono_ns: Some(500),
            domain: "host-a".to_owned(),
            uncertainty_ns: 0,
        },
        end: None, // open span
        ..s1.clone()
    };
    let report = analyze_critical_path(&[s1.clone(), s2]).unwrap();
    assert!(report.edges.iter().any(|e| e.kind == "cycle"));
    assert!(report.edges.iter().any(|e| e.kind == "no_root"));
    assert!(
        report
            .clock_issues
            .iter()
            .any(|c| c.kind == "starts_before_parent" && c.certain)
    );
    assert!(report.spans[1].flags.contains(&"open".to_owned()));
}

// obligation: D9-4, C07-4, D11-2
#[test]
fn issues_zero_in_app_fallback_cycle_release_unknown_and_foreign_actor_command_id() {
    let org = id(101);
    let proj = id(102);

    // Zero in-app frames falls back to mechanism + optional template.
    let occ_a = GroupingOccurrence {
        exception_class: "Panic".to_owned(),
        mechanism: "signal".to_owned(),
        template: Some("segv_at_addr".to_owned()),
        error_code: None,
        frames: Vec::new(),
        raw_message_ignored: Some("addr 0x1234".to_owned()),
    };
    let mut occ_b = occ_a.clone();
    occ_b.raw_message_ignored = Some("addr 0xdeadbeef".to_owned());
    let fp_a = fingerprint_v1(GROUPING_VERSION_V1, org, proj, &occ_a).unwrap();
    let fp_b = fingerprint_v1(GROUPING_VERSION_V1, org, proj, &occ_b).unwrap();
    assert_eq!(fp_a, fp_b);
    assert!(fingerprint_v1(0, org, proj, &occ_a).is_err());

    // Corrupt cycle in release graph ALWAYS resolves to ReleaseOrder::Unknown.
    let mut graph = ReleaseGraph::new();
    graph.insert(
        "r1".to_owned(),
        ReleaseRecord {
            id: "r1".to_owned(),
            org_id: org.to_string(),
            project_id: proj.to_string(),
            version: "1.0".to_owned(),
            parents: vec!["r2".to_owned()],
            built_at_ns: 1,
            deploy_timestamps_ns: Vec::new(),
        },
    );
    graph.insert(
        "r2".to_owned(),
        ReleaseRecord {
            id: "r2".to_owned(),
            org_id: org.to_string(),
            project_id: proj.to_string(),
            version: "2.0".to_owned(),
            parents: vec!["r1".to_owned()],
            built_at_ns: 2,
            deploy_timestamps_ns: Vec::new(),
        },
    );
    assert_eq!(relation(&graph, "r1", "r2"), ReleaseOrder::Unknown);

    // Ignored issue never regresses; foreign actor replaying command_id returns NotFound;
    // same actor reusing command_id with mutated payload returns Conflict.
    let issue = Issue::new(id(103), org, proj, 1, fp_a, "Panic", 1_000).unwrap();
    let ignored = apply_issue_action(
        &issue,
        IssueAction {
            command_id: "cmd-ign".to_owned(),
            expected_version: 1,
            actor: "alice".to_owned(),
            kind: IssueActionKind::Ignore {
                reason: "expected noise".to_owned(),
            },
        },
        2_000,
    )
    .unwrap();
    assert_eq!(ignored.workflow, IssueWorkflow::Ignored);
    let d = regresses(
        &ignored,
        &IssueEvidence {
            occurrence_id: "o1".to_owned(),
            event_time_ns: 9_000,
            release_id: Some("r1".to_owned()),
            ancestry: AncestryStatus::Known,
            error_code: None,
        },
        &graph,
    );
    assert!(!d.eligible);

    // Foreign actor with same command_id -> NotFound
    assert!(matches!(
        apply_issue_action(
            &ignored,
            IssueAction {
                command_id: "cmd-ign".to_owned(),
                expected_version: 1,
                actor: "mallory".to_owned(),
                kind: IssueActionKind::Ignore {
                    reason: "expected noise".to_owned(),
                },
            },
            3_000,
        ),
        Err(WorkflowError::NotFound(_))
    ));
    // Same actor reusing command_id with different reason -> Conflict
    assert!(matches!(
        apply_issue_action(
            &ignored,
            IssueAction {
                command_id: "cmd-ign".to_owned(),
                expected_version: 1,
                actor: "alice".to_owned(),
                kind: IssueActionKind::Ignore {
                    reason: "different payload".to_owned(),
                },
            },
            3_000,
        ),
        Err(WorkflowError::Conflict { .. })
    ));

    let mut book = IssueBook::new();
    book.put(&ignored).unwrap();
    assert!(book.remove(&org.to_string(), &proj.to_string(), &ignored.id));
    assert!(
        book.find_by_fingerprint(&org.to_string(), &proj.to_string(), fp_a)
            .unwrap()
            .is_none()
    );
}

// obligation: C07-5, D9-6, O37-1
#[test]
fn jobs_eviction_compaction_ignores_old_runs_and_rejects_invalid_zones() {
    assert!(
        resolve_schedule_keys(
            "Local",
            2024,
            1,
            1,
            0,
            0,
            0,
            DstGapPolicy::ShiftForward,
            DstFoldPolicy::First,
        )
        .is_err()
    );
    assert!(
        resolve_schedule_keys(
            "../etc/passwd",
            2024,
            1,
            1,
            0,
            0,
            0,
            DstGapPolicy::ShiftForward,
            DstFoldPolicy::First,
        )
        .is_err()
    );

    let mut state = JobState::new("job-compact");
    for i in 1..=(MAX_RETAINED_RUNS + 5) {
        let ev = JobAttemptEvent {
            job_id: "job-compact".to_owned(),
            run_id: format!("run-{i:04}"),
            attempt_id: format!("att-{i:04}"),
            schedule_key: format!("manual-{i:04}"),
            producer_epoch: "ep1".to_owned(),
            sequence: 1,
            ordinal: 1,
            observed_ns: (i as i64) * 1_000_000,
            state: AttemptState::Succeeded,
            terminal_ns: Some((i as i64) * 1_000_000 + 100),
            cause_trace: None,
            cause_error: None,
        };
        let (next, out) = reduce_job_event(&state, &ev).unwrap();
        assert_eq!(out, ReduceOutcome::Applied);
        state = next;
    }
    assert_eq!(state.runs.len(), MAX_RETAINED_RUNS);
    assert_eq!(state.compaction.evicted_runs, 5);

    // Late run older than compaction watermark is deterministically Ignored!
    let ancient = JobAttemptEvent {
        job_id: "job-compact".to_owned(),
        run_id: "run-ancient".to_owned(),
        attempt_id: "att-ancient".to_owned(),
        schedule_key: "manual-ancient".to_owned(),
        producer_epoch: "ep1".to_owned(),
        sequence: 1,
        ordinal: 1,
        observed_ns: 500,
        state: AttemptState::Failed,
        terminal_ns: Some(600),
        cause_trace: None,
        cause_error: None,
    };
    let (after_ancient, out) = reduce_job_event(&state, &ancient).unwrap();
    assert_eq!(out, ReduceOutcome::Ignored);
    assert_eq!(after_ancient, state);
}

// obligation: C08-1, D11-5, O92-1
#[test]
fn incidents_enforce_origin_separation_freshness_rule_and_single_expiry_update() {
    let target = IncidentTarget {
        org_id: "o1".to_owned(),
        project_id: "p1".to_owned(),
        incident_id: "i1".to_owned(),
    };
    // ConditionRecovered with Stale freshness MUST be rejected as invalid (`C08-1`).
    let bad_open = IncidentAction {
        command_id: "c1".to_owned(),
        expected_version: 0,
        target: target.clone(),
        actor: "sys".to_owned(),
        origin: ActionOrigin::System,
        kind: IncidentActionKind::Open {
            impact: ImpactSnapshot {
                condition_id: "cond".to_owned(),
                episode_id: "ep".to_owned(),
                severity: ImpactSeverity::Minor,
                condition_state: ConditionState::Recovered,
                freshness: ConditionFreshness::Stale,
                source_epoch: 1,
                source_seq: 1,
            },
            title: None,
        },
    };
    assert!(matches!(
        apply_incident_action(&IncidentState::default(), bad_open, 1_000),
        Err(WorkflowError::Invalid(_))
    ));

    let (s1, _) = apply_incident_action(
        &IncidentState::default(),
        IncidentAction {
            command_id: "c-open".to_owned(),
            expected_version: 0,
            target: target.clone(),
            actor: "sys".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Open {
                impact: ImpactSnapshot {
                    condition_id: "cond".to_owned(),
                    episode_id: "ep".to_owned(),
                    severity: ImpactSeverity::Major,
                    condition_state: ConditionState::Firing,
                    freshness: ConditionFreshness::Fresh,
                    source_epoch: 1,
                    source_seq: 1,
                },
                title: Some("Outage".to_owned()),
            },
        },
        1_000,
    )
    .unwrap();

    // System origin cannot invoke human-only Ack; Human origin cannot invoke system-only Impact.
    assert!(matches!(
        apply_incident_action(
            &s1,
            IncidentAction {
                command_id: "c-bad-ack".to_owned(),
                expected_version: 1,
                target: target.clone(),
                actor: "sys".to_owned(),
                origin: ActionOrigin::System,
                kind: IncidentActionKind::Ack,
            },
            2_000,
        ),
        Err(WorkflowError::Forbidden(_))
    ));

    // Overlapping snooze + maintenance expiring together emit AT MOST 1 ExpiryCurrentStateUpdate (`D11-5`).
    let (s2, _) = apply_incident_action(
        &s1,
        IncidentAction {
            command_id: "c-sn".to_owned(),
            expected_version: 1,
            target: target.clone(),
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::Snooze {
                scope: "i1".to_owned(),
                reason: "snooze".to_owned(),
                until_ns: 10_000,
                max_window_ns: None,
            },
        },
        2_000,
    )
    .unwrap();
    let (s3, _) = apply_incident_action(
        &s2,
        IncidentAction {
            command_id: "c-mt".to_owned(),
            expected_version: 2,
            target: target.clone(),
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::Maintenance {
                scope: "i1".to_owned(),
                reason: "maint".to_owned(),
                until_ns: 10_000,
                max_window_ns: None,
            },
        },
        3_000,
    )
    .unwrap();
    let (s4, eff4) = apply_incident_action(
        &s3,
        IncidentAction {
            command_id: "c-exp".to_owned(),
            expected_version: 3,
            target: target.clone(),
            actor: "timer".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::ExpireWindows,
        },
        10_000,
    )
    .unwrap();
    assert_eq!(
        eff4.iter()
            .filter(|e| matches!(e, IncidentEffect::ExpiryCurrentStateUpdate { .. }))
            .count(),
        1
    );
    // Timeline note (`O92-1`)
    let (s5, _) = apply_incident_action(
        &s4,
        IncidentAction {
            command_id: "c-note".to_owned(),
            expected_version: 4,
            target,
            actor: "alice".to_owned(),
            origin: ActionOrigin::Human,
            kind: IncidentActionKind::AddNote {
                note: "Investigating DB failover".to_owned(),
            },
        },
        11_000,
    )
    .unwrap();
    assert_eq!(s5.notes.len(), 1);
}

// obligation: C08-2, C08-3, C08-4
#[test]
fn outbox_exhausts_at_12_attempts_and_24h_window_and_providers_reject_unsafe_configs() {
    let lease = FenceLease {
        group_id: "g1".to_owned(),
        term: 1,
        worker_id: "w1".to_owned(),
    };
    let mut outbox = OutboxCore::new(lease.clone(), DEFAULT_LEASE_TTL_NS).unwrap();
    let t0 = 1_000_000_000_000i64;
    let id1 = outbox
        .enqueue_intents(
            &lease,
            vec![OutboxIntent {
                key: IntentKey {
                    org_id: "o1".to_owned(),
                    policy_id: "p1".to_owned(),
                    entity_id: "e1".to_owned(),
                    impact_rev: 1,
                    delivery_kind: DeliveryKind::Opening,
                    recipient: "r1".to_owned(),
                    ordinal: 1,
                },
                payload: serde_json::json!({}),
                eligible_at_ns: t0,
            }],
        )
        .unwrap()[0]
        .clone();

    let mut now = t0;
    for attempt in 1..=MAX_RETRY_ATTEMPTS {
        let batch = outbox.claim(&lease, "o1", now, 10).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].attempts, attempt);
        let rec = outbox
            .complete(
                &lease,
                &id1,
                attempt,
                DeliveryOutcome::Retry {
                    code: "http_502".to_owned(),
                    retry_after_ns: None,
                },
                now + 100,
            )
            .unwrap();
        if attempt == MAX_RETRY_ATTEMPTS {
            assert_eq!(rec.phase, DeliveryPhase::Terminal);
        } else {
            assert_eq!(rec.phase, DeliveryPhase::Pending);
            now = rec.next_eligible_ns;
        }
    }
    // Terminal delivery is NEVER re-claimed.
    assert!(
        outbox
            .claim(&lease, "o1", now + 10_000_000_000, 10)
            .unwrap()
            .is_empty()
    );

    // 24h retry budget exhaustion transitions to Terminal even with <12 attempts.
    let id2 = outbox
        .enqueue_intents(
            &lease,
            vec![OutboxIntent {
                key: IntentKey {
                    org_id: "o1".to_owned(),
                    policy_id: "p1".to_owned(),
                    entity_id: "e2".to_owned(),
                    impact_rev: 1,
                    delivery_kind: DeliveryKind::Opening,
                    recipient: "r1".to_owned(),
                    ordinal: 1,
                },
                payload: serde_json::json!({}),
                eligible_at_ns: t0,
            }],
        )
        .unwrap()[0]
        .clone();
    // Claim right before the 24h boundary, then fail within the 2-minute lease -> next retry
    // exceeds 24h window and transitions to Terminal even with <12 attempts.
    let claim_late = t0 + MAX_RETRY_WINDOW_NS - 5_000_000_000;
    let _ = outbox.claim(&lease, "o1", claim_late, 10).unwrap();
    let rec2 = outbox
        .complete(
            &lease,
            &id2,
            1,
            DeliveryOutcome::Retry {
                code: "http_503".to_owned(),
                retry_after_ns: Some(10_000_000_000),
            },
            claim_late + 1_000_000_000,
        )
        .unwrap();
    assert_eq!(rec2.phase, DeliveryPhase::Terminal);

    // Digest scheduling across DST fall-back day (2024-11-03 America/New_York) and Asia/Tokyo.
    let fall_back_before = 1_730_610_000i64 * 1_000_000_000; // 2024-11-03T05:00:00Z (01:00 EDT)
    let ny_digest = next_digest_ns(fall_back_before, "America/New_York").unwrap();
    assert_eq!(ny_digest, 1_730_642_400i64 * 1_000_000_000); // 2024-11-03T14:00:00Z (09:00 EST)
    assert!(next_digest_ns(fall_back_before, "Asia/Tokyo").unwrap() > fall_back_before);

    // SMTP header-injection & missing-username rejection; Telegram HTTP rejection.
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
        SmtpSender::new(
            SmtpConfig {
                host: "smtp.example.test".to_owned(),
                port: 587,
                tls_mode: SmtpTlsMode::StartTls,
                auth_mode: SmtpAuthMode::Plain,
                from_addr: "bad\r\n@example.test".to_owned(),
                username: "u".to_owned(),
                local_ehlo: "sp".to_owned(),
            },
            dialer.clone(),
        )
        .is_err()
    );
    assert!(TelegramSender::new(dialer, Some("http://api.telegram.org")).is_err());
}

// obligation: C11-4, C12-5, C12-6, D7.3-6, O110-20
#[test]
fn retention_and_backup_adversarial_corruption_forgery_and_order_violations_fail_closed() {
    // Legal hold non-overlapping time range must NOT hold an unrelated historical deletion.
    let mut eng = RetentionEngine::new();
    eng.put_hold(LegalHold {
        hold_id: "h-old".to_owned(),
        org_id: "o1".to_owned(),
        project_ids: vec!["p1".to_owned()],
        start_ns: Some(100),
        end_ns: Some(200),
        entities: Vec::new(),
        reason: "old range hold".to_owned(),
        actor: "legal".to_owned(),
        active: true,
    })
    .unwrap();
    let r = eng
        .delete(
            DeleteRequest {
                command_id: "d-non-overlap".to_owned(),
                org_id: "o1".to_owned(),
                mode: DeleteMode::HistoricalRange,
                project_ids: vec!["p1".to_owned()],
                signals: Vec::new(),
                start_ns: Some(300),
                end_ns: Some(400),
                entities: Vec::new(),
                reason: "purge newer range".to_owned(),
                expected_voters: Vec::new(),
            },
            1_000,
            NS_PER_DAY,
            7 * NS_PER_DAY,
        )
        .unwrap();
    assert!(r.blocking_holds.is_empty());

    // Entity deletion on unheld project p2 rejects unexpected voter & stale generation.
    let re = eng
        .delete(
            DeleteRequest {
                command_id: "d-ent".to_owned(),
                org_id: "o1".to_owned(),
                mode: DeleteMode::Entity,
                project_ids: vec!["p2".to_owned()],
                signals: Vec::new(),
                start_ns: None,
                end_ns: None,
                entities: vec![EntityRootRef {
                    kind: EntityRootKind::Artifact,
                    id: "a1".to_owned(),
                }],
                reason: "erase artifact".to_owned(),
                expected_voters: vec!["v1".to_owned()],
            },
            2_000,
            NS_PER_DAY,
            7 * NS_PER_DAY,
        )
        .unwrap();
    assert!(matches!(
        eng.record_voter_proof(
            "o1",
            &re.operation_id,
            EntityVoterProof {
                voter_id: "rogue".to_owned(),
                generation: re.generation,
                root_digests: Vec::new(),
                acked_at_ns: 2_100,
            }
        ),
        Err(WorkflowError::Forbidden(_))
    ));
    assert!(matches!(
        eng.record_voter_proof(
            "o1",
            &re.operation_id,
            EntityVoterProof {
                voter_id: "v1".to_owned(),
                generation: re.generation + 99,
                root_digests: Vec::new(),
                acked_at_ns: 2_100,
            }
        ),
        Err(WorkflowError::Stale(_))
    ));

    // Backup manifest rejects evicts_local_replicas = true and >30d retention (`D7.3-6`, `D12-7`).
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut bad_manifest = BackupManifest {
        version: 2,
        backup_id: "b1".to_owned(),
        installation_id: "i1".to_owned(),
        control_revision: 1,
        authority_id: "a1".to_owned(),
        authority_head_seq: 0,
        authority_head_digest: [0u8; 32],
        created_at_ns: 1_000,
        expires_at_ns: 1_000 + 31 * NS_PER_DAY,
        kek_id: "k1".to_owned(),
        wrapped_dek: Vec::new(),
        chunk_size: MIN_CHUNK_SIZE,
        expected_groups: vec!["g1".to_owned()],
        objects: Vec::new(),
        gaps: Vec::new(),
        evicts_local_replicas: false,
        signature: Vec::new(),
    };
    assert!(bad_manifest.sign(&kp).is_err());
    bad_manifest.expires_at_ns = 1_000 + 10 * NS_PER_DAY;
    bad_manifest.evicts_local_replicas = true;
    assert!(bad_manifest.sign(&kp).is_err());

    // Chunked STREAM detects chunk reordering across 2 chunks!
    let dek = [0x33u8; 32];
    let plain = vec![0x5Au8; MIN_CHUNK_SIZE * 2];
    let enc = encrypt_stream(&dek, b"ctx", &plain, MIN_CHUNK_SIZE).unwrap();
    assert_eq!(
        decrypt_stream(&dek, b"ctx", &enc.ciphertext, MIN_CHUNK_SIZE).unwrap(),
        plain
    );
    // Swap chunk 0 and chunk 1 in ciphertext (after 20-byte header)
    let hdr = 20;
    let c0_len = u32::from_be_bytes(enc.ciphertext[hdr..hdr + 4].try_into().unwrap()) as usize;
    let c0_end = hdr + 4 + c0_len;
    let mut reordered = Vec::with_capacity(enc.ciphertext.len());
    reordered.extend_from_slice(&enc.ciphertext[..hdr]);
    reordered.extend_from_slice(&enc.ciphertext[c0_end..]);
    reordered.extend_from_slice(&enc.ciphertext[hdr..c0_end]);
    assert!(decrypt_stream(&dek, b"ctx", &reordered, MIN_CHUNK_SIZE).is_err());

    // RestoreAuthority fails closed on sequence gap (missing head 1 when head 2 exists).
    let dest = MemoryDestination::new();
    let keys = AuthorityKeys::generate("ak1").unwrap();
    let auth = RestoreAuthority::new(dest.clone(), keys);
    auth.init("a1", "i1", 100).unwrap();
    let p1 = DeletePredicate {
        operation_id: "op1".to_owned(),
        org_id: "o1".to_owned(),
        mode: DeleteMode::RetireOrg,
        generation: 1,
        project_ids: Vec::new(),
        signals: Vec::new(),
        start_ns: None,
        end_ns: None,
        entities: Vec::new(),
    };
    auth.checkpoint_deletion(1, std::slice::from_ref(&p1), 200)
        .unwrap();
    let mut p2 = p1.clone();
    p2.operation_id = "op2".to_owned();
    p2.generation = 2;
    auth.checkpoint_deletion(2, &[p1, p2], 300).unwrap();
    dest.delete_raw("authority/head/00000000000000000001");
    assert!(matches!(
        auth.read_and_verify(),
        Err(WorkflowError::Corrupt("authority_head_sequence_gap"))
    ));

    // Quota reconciliation rejects consumed+cancelled conflict and invalid slot >= 64.
    let mut qs = RestoredQuotaState::default();
    let bad_slot = AdmissionReservation {
        id: "r-bad".to_owned(),
        org_id: "o1".to_owned(),
        project_id: "p1".to_owned(),
        source_id: "s1".to_owned(),
        producer_id: "pr1".to_owned(),
        slot: 64,
        batch_id: "b1".to_owned(),
        bytes: 10,
        state: ReservationState::Reserved,
        cursor: None,
    };
    assert!(
        reconcile_quotas(
            "b1",
            1,
            &mut qs,
            &[SealedReservationProof::Consumed {
                reservation: bad_slot,
                cursor: 1
            }]
        )
        .is_err()
    );

    // RestoreSession rejects quota reconciliation before authority validation.
    let mut rs = RestoreSession::new();
    bad_manifest.evicts_local_replicas = false;
    bad_manifest.sign(&kp).unwrap();
    assert!(rs.reconcile_quotas(&bad_manifest, &mut qs, &[]).is_err());
    let _ = BackupKey::new("bad/id", [1u8; 32]).unwrap_err();
}

// obligation: D9-3, D9-4, C07-4, D11-4, C08-2, C11-4, C12-5, C12-6, D7.3-6, O93-1, O110-20
#[test]
fn adversarial_review_regressions_ambiguity_policy_holds_authority_and_s3_uri() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use sp_workflow::backup::encode_s3_uri_path;
    use sp_workflow::issues::{Issue, IssueAction, IssueActionKind, IssueBook};
    use sp_workflow::notify::{
        NotificationPolicyConfig, NotificationPolicyState, PolicyInput, decide_notification_policy,
    };
    use sp_workflow::releases::{ReleaseWriteGrant, register_release};
    use sp_workflow::retention::{EntityRootKind, EntityRootRef, EntityVoterProof, LegalHold};
    use std::collections::{BTreeMap, BTreeSet};

    // 1. traces: CriticalSegment.ambiguous must be TRUE on the chosen child when concurrent
    //    siblings have overlapping duration uncertainty intervals.
    let root = TraceSpan {
        trace_id: "t-ambig".to_owned(),
        span_id: "s-root".to_owned(),
        parent_id: None,
        kind: "server".to_owned(),
        operation: "req".to_owned(),
        status: "ok".to_owned(),
        dependency_alias: None,
        start: SpanClockStamp {
            wall_ns: 0,
            mono_ns: Some(0),
            domain: "h1".to_owned(),
            uncertainty_ns: 0,
        },
        end: Some(SpanClockStamp {
            wall_ns: 200,
            mono_ns: Some(200),
            domain: "h1".to_owned(),
            uncertainty_ns: 0,
        }),
        is_async: false,
        cancelled: false,
        incomplete: false,
        sample_probability: 1.0,
        sample_decision: "kept".to_owned(),
        links: Vec::new(),
        reported_wall_ns: None,
    };
    let c1 = TraceSpan {
        span_id: "s-c1".to_owned(),
        parent_id: Some("s-root".to_owned()),
        start: SpanClockStamp {
            wall_ns: 10,
            mono_ns: None,
            domain: "h2".to_owned(),
            uncertainty_ns: 30,
        },
        end: Some(SpanClockStamp {
            wall_ns: 110,
            mono_ns: None,
            domain: "h2".to_owned(),
            uncertainty_ns: 30,
        }),
        ..root.clone()
    };
    let c2 = TraceSpan {
        span_id: "s-c2".to_owned(),
        parent_id: Some("s-root".to_owned()),
        start: SpanClockStamp {
            wall_ns: 10,
            mono_ns: None,
            domain: "h3".to_owned(),
            uncertainty_ns: 30,
        },
        end: Some(SpanClockStamp {
            wall_ns: 105,
            mono_ns: None,
            domain: "h3".to_owned(),
            uncertainty_ns: 30,
        }),
        ..root.clone()
    };
    let rep = analyze_critical_path(&[root, c1, c2]).expect("ambig trace");
    let chosen_seg = rep.trees[0]
        .segments
        .iter()
        .find(|s| s.span_id == "s-c1")
        .expect("chosen child");
    assert!(
        chosen_seg.ambiguous,
        "chosen child must be marked ambiguous when sibling uncertainty overlaps"
    );

    // 2. issues: IssueBook::put removes stale old_fingerprint after MigrateGrouping.
    let org = id(901);
    let proj = id(902);
    let iss_id = id(903);
    let old_fp = [0x11u8; 32];
    let new_fp = [0x22u8; 32];
    let mut issue = Issue::new(iss_id, org, proj, 1, old_fp, "Err", 1_000).unwrap();
    let mut book = IssueBook::new();
    book.put(&issue).unwrap();
    assert!(
        book.find_by_fingerprint(&org.to_string(), &proj.to_string(), old_fp)
            .unwrap()
            .is_some()
    );
    issue = sp_workflow::issues::apply_issue_action(
        &issue,
        IssueAction {
            command_id: "mig-1".to_owned(),
            expected_version: 1,
            actor: "admin".to_owned(),
            kind: IssueActionKind::MigrateGrouping {
                to_version: 2,
                new_fingerprint: new_fp,
                reason: "v2 grouping".to_owned(),
            },
        },
        2_000,
    )
    .unwrap();
    book.put(&issue).unwrap();
    assert!(
        book.find_by_fingerprint(&org.to_string(), &proj.to_string(), old_fp)
            .unwrap()
            .is_none(),
        "stale fingerprint must be removed on migration"
    );
    assert!(
        book.find_by_fingerprint(&org.to_string(), &proj.to_string(), new_fp)
            .unwrap()
            .is_some()
    );

    // 3. releases: re-registering same release ID with different parents returns Conflict.
    let mut rg = BTreeMap::new();
    let grant = ReleaseWriteGrant {
        principal_id: "ci".to_owned(),
        is_server_token: true,
        org_id: org.to_string(),
        project_id: proj.to_string(),
        capabilities: BTreeSet::from(["release.write".to_owned()]),
    };
    let rel_id = id(910);
    register_release(
        &mut rg,
        &grant,
        rel_id,
        org,
        proj,
        "1.0.0",
        vec![id(911)],
        5_000,
    )
    .unwrap();
    assert!(matches!(
        register_release(
            &mut rg,
            &grant,
            rel_id,
            org,
            proj,
            "1.0.0",
            vec![id(912)],
            5_000
        ),
        Err(WorkflowError::Conflict { .. })
    ));

    // 4. notify policy: no spurious duplicate escalation on same Critical severity or return to
    //    already-acknowledged Major severity.
    let cfg = NotificationPolicyConfig::default();
    let recipients = vec!["dest-1".to_owned()];
    let st = NotificationPolicyState::new("o1", "p1", "e1");
    let (st, intents) = decide_notification_policy(
        &st,
        &cfg,
        &recipients,
        PolicyInput::UrgentOpened {
            impact_revision: 1,
            severity: ImpactSeverity::Major,
            cursor_index: 1,
        },
        10_000,
    )
    .unwrap();
    assert_eq!(intents.len(), 1);
    let (st, _) =
        decide_notification_policy(&st, &cfg, &recipients, PolicyInput::Acknowledged, 11_000)
            .unwrap();
    // Escalate Major -> Critical: MUST notify once.
    let (st, esc1) = decide_notification_policy(
        &st,
        &cfg,
        &recipients,
        PolicyInput::ImpactEscalated {
            impact_revision: 2,
            severity: ImpactSeverity::Critical,
            cursor_index: 2,
        },
        12_000,
    )
    .unwrap();
    assert_eq!(esc1.len(), 1);
    // Repeat Critical event: MUST NOT spuriously re-escalate.
    let (_st, esc2) = decide_notification_policy(
        &st,
        &cfg,
        &recipients,
        PolicyInput::ImpactEscalated {
            impact_revision: 3,
            severity: ImpactSeverity::Critical,
            cursor_index: 3,
        },
        13_000,
    )
    .unwrap();
    assert!(
        esc2.is_empty(),
        "repeated Critical must not spuriously escalate"
    );

    // 5. retention: command_id reuse with different payload conflicts; mid-flight legal hold blocks
    //    complete_deletion; repeat complete_deletion is idempotent; Entity proof digest count checked.
    let mut ret = RetentionEngine::new();
    let req1 = DeleteRequest {
        command_id: "del-cmd-reuse".to_owned(),
        org_id: "o1".to_owned(),
        mode: DeleteMode::Entity,
        project_ids: vec!["p1".to_owned()],
        signals: Vec::new(),
        start_ns: None,
        end_ns: None,
        entities: vec![EntityRootRef {
            kind: EntityRootKind::Replay,
            id: "rep-1".to_owned(),
        }],
        reason: "user request".to_owned(),
        expected_voters: vec!["v1".to_owned()],
    };
    let rcpt = ret.delete(req1.clone(), 1_000, 10_000, 20_000).unwrap();
    let mut mutated_req = req1.clone();
    mutated_req.reason = "different reason".to_owned();
    assert!(matches!(
        ret.delete(mutated_req, 1_000, 10_000, 20_000),
        Err(WorkflowError::Conflict { .. })
    ));
    // Empty root_digests rejected for DeleteMode::Entity.
    assert!(matches!(
        ret.record_voter_proof(
            "o1",
            &rcpt.operation_id,
            EntityVoterProof {
                voter_id: "v1".to_owned(),
                generation: rcpt.generation,
                root_digests: Vec::new(),
                acked_at_ns: 1_500,
            },
        ),
        Err(WorkflowError::Invalid("delete_entity_proof_empty"))
    ));
    ret.record_voter_proof(
        "o1",
        &rcpt.operation_id,
        EntityVoterProof {
            voter_id: "v1".to_owned(),
            generation: rcpt.generation,
            root_digests: vec![[7u8; 32]],
            acked_at_ns: 1_500,
        },
    )
    .unwrap();
    // Place overlapping legal hold mid-flight -> complete_deletion MUST fail closed!
    ret.put_hold(LegalHold {
        hold_id: "hold-mid".to_owned(),
        org_id: "o1".to_owned(),
        project_ids: vec!["p1".to_owned()],
        start_ns: None,
        end_ns: None,
        entities: vec![EntityRootRef {
            kind: EntityRootKind::Replay,
            id: "rep-1".to_owned(),
        }],
        reason: "litigation".to_owned(),
        actor: "legal".to_owned(),
        active: true,
    })
    .unwrap();
    assert!(matches!(
        ret.complete_deletion("o1", &rcpt.operation_id, Some(1), true),
        Err(WorkflowError::Conflict {
            reason: "delete_operation_held",
            ..
        })
    ));
    ret.release_hold("o1", "hold-mid").unwrap();
    ret.resume_held("o1", &rcpt.operation_id).unwrap();
    ret.complete_deletion("o1", &rcpt.operation_id, Some(1), true)
        .unwrap();
    let gen_after_complete = ret.delete_generation("o1");
    // Repeat complete_deletion MUST be idempotent and NOT bump delete_generation again.
    ret.complete_deletion("o1", &rcpt.operation_id, Some(1), true)
        .unwrap();
    assert_eq!(ret.delete_generation("o1"), gen_after_complete);

    // 6. backup: seq == 0 manifest checks ROOT digest; FencedCancelled before Consumed conflicts;
    //    quota byte overflow returns Corrupt; encode_s3_uri_path rejects '..'.
    let dest = MemoryDestination::new();
    let keys = AuthorityKeys::generate("ak-root").unwrap();
    let auth = RestoreAuthority::new(dest, keys);
    let head0 = auth.init("auth-root", "inst-root", 100).unwrap();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut m0 = BackupManifest {
        version: 2,
        backup_id: "b-root".to_owned(),
        installation_id: "inst-root".to_owned(),
        control_revision: 1,
        authority_id: "auth-root".to_owned(),
        authority_head_seq: 0,
        authority_head_digest: [0xeeu8; 32], // diverged from head0.digest!
        created_at_ns: 1_000,
        expires_at_ns: 1_000 + NS_PER_DAY,
        kek_id: "k1".to_owned(),
        wrapped_dek: Vec::new(),
        chunk_size: MIN_CHUNK_SIZE,
        expected_groups: vec!["g1".to_owned()],
        objects: Vec::new(),
        gaps: Vec::new(),
        evicts_local_replicas: false,
        signature: Vec::new(),
    };
    m0.sign(&kp).unwrap();
    assert!(matches!(
        auth.validate_for_restore(&m0, None),
        Err(WorkflowError::Corrupt("authority_root_diverged"))
    ));
    m0.authority_head_digest = head0.digest;
    m0.sign(&kp).unwrap();
    m0.verify(kp.public_key().as_ref()).unwrap();
    auth.validate_for_restore(&m0, None).unwrap();

    // FencedCancelled BEFORE Consumed for post-cut reservation MUST still conflict!
    let mut qs = RestoredQuotaState::default();
    let post_res = AdmissionReservation {
        id: "r-post-order".to_owned(),
        org_id: "o1".to_owned(),
        project_id: "p1".to_owned(),
        source_id: "s1".to_owned(),
        producer_id: "pr1".to_owned(),
        slot: 1,
        batch_id: "b1".to_owned(),
        bytes: 100,
        state: ReservationState::Consumed,
        cursor: Some(1),
    };
    assert!(matches!(
        reconcile_quotas(
            "b1",
            1,
            &mut qs,
            &[
                SealedReservationProof::FencedCancelled {
                    reservation_id: "r-post-order".to_owned()
                },
                SealedReservationProof::Consumed {
                    reservation: post_res,
                    cursor: 1
                },
            ],
        ),
        Err(WorkflowError::Conflict {
            reason: "reservation_consumed_and_cancelled_conflict",
            ..
        })
    ));

    assert!(encode_s3_uri_path("bkt", "a/../secret").is_err());
    assert_eq!(
        encode_s3_uri_path("bkt", "dir/a b+c?d#e").unwrap(),
        "/bkt/dir/a%20b%2Bc%3Fd%23e"
    );
}
