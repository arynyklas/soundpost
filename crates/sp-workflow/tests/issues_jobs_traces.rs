// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use sp_model::{Id, SpanId};
use sp_sim::{Seed, SimRng};
use sp_workflow::WorkflowError;
use sp_workflow::issues::{
    AncestryStatus, GROUPING_VERSION_V1, GroupingFrame, GroupingOccurrence, Issue, IssueAction,
    IssueActionKind, IssueBook, IssueEvidence, IssueGap, IssueWorkflow, MAX_COMMANDS_PER_GROUP,
    MAX_GAPS_PER_GROUP, apply_issue_action, fingerprint_v1, ingest_issue_evidence, regresses,
};
use sp_workflow::jobs::{
    AttemptState, DEFAULT_GRACE_NS, DEFAULT_MAX_CLOCK_SKEW_NS, DstFoldPolicy, DstGapPolicy,
    JobAttemptEvent, JobBook, JobHealth, JobState, OverlapDecision, OverlapPolicy, ReduceOutcome,
    RunStatus, ScheduleKey, reduce_job_event, resolve_schedule_keys, validate_clock_skew,
    validate_proposal,
};
use sp_workflow::releases::{
    ActiveSourceBuild, DeployRecord, ReleaseGraph, ReleaseOrder, ReleaseWriteGrant,
    derive_service_releases, record_deploy, register_release, relation,
};
use sp_workflow::traces::{
    DurationBasis, SpanClockStamp, TraceLink, TraceSpan, analyze_critical_path,
    export_error_independent_of_sampling,
};

fn test_id(seed: u64) -> Id {
    let mut rng = SimRng::new(Seed(seed));
    Id::random(&mut rng)
}

fn test_span_id(seed: u64) -> SpanId {
    let mut rng = SimRng::new(Seed(seed));
    SpanId::random(&mut rng)
}

// obligation: D9-3, R06-1
#[test]
fn traces_critical_path_handles_concurrency_clock_uncertainty_missing_spans_and_sampling() {
    let spans = vec![
        TraceSpan {
            trace_id: "trace-1".to_owned(),
            span_id: "root".to_owned(),
            parent_id: None,
            kind: "server".to_owned(),
            operation: "GET /checkout".to_owned(),
            status: "ok".to_owned(),
            dependency_alias: None,
            start: SpanClockStamp {
                wall_ns: 1_000_000,
                mono_ns: Some(10_000),
                domain: "node-a".to_owned(),
                uncertainty_ns: 0,
            },
            end: Some(SpanClockStamp {
                wall_ns: 1_100_000,
                mono_ns: Some(110_000),
                domain: "node-a".to_owned(),
                uncertainty_ns: 0,
            }),
            is_async: false,
            cancelled: false,
            incomplete: false,
            sample_probability: 0.25,
            sample_decision: "kept".to_owned(),
            links: vec![TraceLink {
                trace_id: "trace-other".to_owned(),
                span_id: "ext-1".to_owned(),
            }],
            reported_wall_ns: Some(1_101_000),
        },
        // Two concurrent children: fast-child (20us) vs slow-child (70us)
        TraceSpan {
            trace_id: "trace-1".to_owned(),
            span_id: "fast-child".to_owned(),
            parent_id: Some("root".to_owned()),
            kind: "client".to_owned(),
            operation: "redis.get".to_owned(),
            status: "ok".to_owned(),
            dependency_alias: Some("redis".to_owned()),
            start: SpanClockStamp {
                wall_ns: 1_010_000,
                mono_ns: Some(20_000),
                domain: "node-a".to_owned(),
                uncertainty_ns: 0,
            },
            end: Some(SpanClockStamp {
                wall_ns: 1_030_000,
                mono_ns: Some(40_000),
                domain: "node-a".to_owned(),
                uncertainty_ns: 0,
            }),
            is_async: false,
            cancelled: false,
            incomplete: false,
            sample_probability: 0.25,
            sample_decision: "kept".to_owned(),
            links: Vec::new(),
            reported_wall_ns: Some(1_031_000),
        },
        TraceSpan {
            trace_id: "trace-1".to_owned(),
            span_id: "slow-child".to_owned(),
            parent_id: Some("root".to_owned()),
            kind: "client".to_owned(),
            operation: "pg.query".to_owned(),
            status: "ok".to_owned(),
            dependency_alias: Some("postgres".to_owned()),
            start: SpanClockStamp {
                wall_ns: 1_012_000,
                mono_ns: None,
                domain: "node-b".to_owned(),
                uncertainty_ns: 5_000,
            },
            end: Some(SpanClockStamp {
                wall_ns: 1_082_000,
                mono_ns: None,
                domain: "node-b".to_owned(),
                uncertainty_ns: 5_000,
            }),
            is_async: false,
            cancelled: false,
            incomplete: false,
            sample_probability: 0.25,
            sample_decision: "kept".to_owned(),
            links: Vec::new(),
            reported_wall_ns: Some(1_083_000),
        },
        // Orphan span whose parent is missing
        TraceSpan {
            trace_id: "trace-1".to_owned(),
            span_id: "orphan-span".to_owned(),
            parent_id: Some("missing-parent-99".to_owned()),
            kind: "internal".to_owned(),
            operation: "worker.step".to_owned(),
            status: "error".to_owned(),
            dependency_alias: None,
            start: SpanClockStamp {
                wall_ns: 1_050_000,
                mono_ns: Some(50_000),
                domain: "node-a".to_owned(),
                uncertainty_ns: 0,
            },
            end: Some(SpanClockStamp {
                wall_ns: 1_060_000,
                mono_ns: Some(60_000),
                domain: "node-a".to_owned(),
                uncertainty_ns: 0,
            }),
            is_async: false,
            cancelled: false,
            incomplete: false,
            sample_probability: 0.25,
            sample_decision: "kept".to_owned(),
            links: Vec::new(),
            reported_wall_ns: Some(1_061_000),
        },
    ];

    let report = analyze_critical_path(&spans).expect("valid trace");
    assert_eq!(report.span_count, 4);
    assert!(report.unlike_clock_domains);
    assert_eq!(report.max_uncertainty_ns, 5_000);
    assert!(report.sampling.sampled);
    assert!(report.edges.iter().any(|e| e.kind == "missing_parent"));
    assert!(report.edges.iter().any(|e| e.kind == "link_foreign_trace"));

    let main_tree = report.trees.iter().find(|t| !t.orphan).expect("main root");
    assert_eq!(main_tree.duration.basis, DurationBasis::SameDomainMonotonic);
    assert_eq!(main_tree.duration.min_ns, 100_000);
    // Critical path selects root -> slow-child, counting fast-child as parallel off-path.
    assert_eq!(main_tree.segments[0].span_id, "root");
    assert_eq!(main_tree.segments[0].parallel_siblings_off_path, 1);
    assert_eq!(main_tree.segments[1].span_id, "slow-child");

    let orphan_tree = report.trees.iter().find(|t| t.orphan).expect("orphan tree");
    assert_eq!(orphan_tree.root_span_id, "orphan-span");

    // Error occurrence exports independently even when enclosing trace was NOT sampled in!
    let exported = export_error_independent_of_sampling(
        test_id(1),
        test_id(2),
        test_id(3),
        Some(test_id(4)),
        Some(test_span_id(5)),
        false,
        "DatabaseTimeoutError",
        Some("DB_TIMEOUT"),
        1_090_000,
    )
    .expect("export error independent of trace sampling");
    assert!(!exported.trace_sampled_in);
    assert_eq!(exported.exception_class, "DatabaseTimeoutError");
}

// obligation: D9-4, R06-1
#[test]
fn error_grouping_v1_ignores_raw_message_caps_8_in_app_frames_and_audits_migrations() {
    let org = test_id(10);
    let proj = test_id(11);
    let mut frames = Vec::new();
    // Add 10 in-app frames + 2 framework frames
    for i in 0..10 {
        frames.push(GroupingFrame {
            in_app: true,
            module: format!("app.mod{i}"),
            artifact: format!("src/mod{i}.rs"),
            function: format!("handle_{i}"),
        });
    }
    frames.push(GroupingFrame {
        in_app: false,
        module: "stdlib.net".to_owned(),
        artifact: "stdlib/net.rs".to_owned(),
        function: "read".to_owned(),
    });

    let occ1 = GroupingOccurrence {
        exception_class: "PaymentError".to_owned(),
        mechanism: "generic".to_owned(),
        template: None,
        error_code: Some("CARD_DECLINED".to_owned()),
        frames: frames.clone(),
        raw_message_ignored: Some("card ending 1111 declined for user alice".to_owned()),
    };
    let mut occ2 = occ1.clone();
    occ2.raw_message_ignored = Some("totally different PII message 9999 bob".to_owned());
    // Mutating frame #9 and #10 (beyond 8 in-app frames) must NOT change v1 fingerprint!
    occ2.frames[8].function = "changed_9th_frame".to_owned();
    occ2.frames[9].function = "changed_10th_frame".to_owned();

    let fp1 = fingerprint_v1(GROUPING_VERSION_V1, org, proj, &occ1).expect("fp1");
    let fp2 = fingerprint_v1(GROUPING_VERSION_V1, org, proj, &occ2).expect("fp2");
    assert_eq!(
        fp1, fp2,
        "raw message and frames past 8 must not change fingerprint"
    );

    // Changing approved error_code MUST change fingerprint.
    let mut occ3 = occ1.clone();
    occ3.error_code = Some("INSUFFICIENT_FUNDS".to_owned());
    let fp3 = fingerprint_v1(GROUPING_VERSION_V1, org, proj, &occ3).expect("fp3");
    assert_ne!(fp1, fp3);

    // Path traversal artifact must be rejected.
    let mut bad = occ1.clone();
    bad.frames[0].artifact = "../../etc/passwd".to_owned();
    assert!(matches!(
        fingerprint_v1(GROUPING_VERSION_V1, org, proj, &bad),
        Err(WorkflowError::Invalid(_))
    ));

    // Audited grouping migration records actor, reason, versions, and old->new fingerprint.
    let issue = Issue::new(
        test_id(12),
        org,
        proj,
        GROUPING_VERSION_V1,
        fp1,
        "PaymentError",
        10_000,
    )
    .expect("issue");
    let migrated = apply_issue_action(
        &issue,
        IssueAction {
            command_id: "mig-1".to_owned(),
            expected_version: 1,
            actor: "admin-1".to_owned(),
            kind: IssueActionKind::MigrateGrouping {
                to_version: 2,
                new_fingerprint: fp3,
                reason: "upgrade grouping ruleset to v2".to_owned(),
            },
        },
        20_000,
    )
    .expect("migrate");
    assert_eq!(migrated.grouping_version, 2);
    assert_eq!(migrated.fingerprint, fp3);
    assert_eq!(migrated.migrations.len(), 1);
    assert_eq!(migrated.migrations[0].old_fingerprint, fp1);
    assert_eq!(migrated.migrations[0].new_fingerprint, fp3);
}

// obligation: C07-4, D11-2, O37-1, O84-2, O85-2, R12-1
#[test]
fn issue_partial_order_ancestry_idempotent_actions_bounds_and_per_record_book() {
    let org = test_id(20);
    let proj = test_id(21);
    let r1 = test_id(22);
    let r2 = test_id(23);
    let r_branch = test_id(24);
    let r_missing = test_id(25);

    let mut grant_caps = BTreeSet::new();
    grant_caps.insert("release.write".to_owned());
    let grant = ReleaseWriteGrant {
        principal_id: "ci-bot".to_owned(),
        is_server_token: true,
        org_id: org.to_string(),
        project_id: proj.to_string(),
        capabilities: grant_caps,
    };

    let mut graph = ReleaseGraph::new();
    register_release(&mut graph, &grant, r1, org, proj, "v1.0.0", vec![], 1_000).unwrap();
    register_release(&mut graph, &grant, r2, org, proj, "v1.1.0", vec![r1], 2_000).unwrap();
    // Concurrent branch with lexically larger version "v9.9.9" — NOT a descendant of r2!
    register_release(
        &mut graph,
        &grant,
        r_branch,
        org,
        proj,
        "v9.9.9",
        vec![r1],
        3_000,
    )
    .unwrap();

    assert_eq!(
        relation(&graph, &r2.to_string(), &r1.to_string()),
        ReleaseOrder::Descendant
    );
    assert_eq!(
        relation(&graph, &r1.to_string(), &r2.to_string()),
        ReleaseOrder::Ancestor
    );
    assert_eq!(
        relation(&graph, &r_branch.to_string(), &r2.to_string()),
        ReleaseOrder::Concurrent
    );
    assert_eq!(
        relation(&graph, &r_missing.to_string(), &r2.to_string()),
        ReleaseOrder::Unknown
    );

    let fp = [0x42u8; 32];
    let issue = Issue::new(test_id(26), org, proj, 1, fp, "NullPtr", 1_000).unwrap();
    let resolved = apply_issue_action(
        &issue,
        IssueAction {
            command_id: "cmd-res-1".to_owned(),
            expected_version: 1,
            actor: "alice".to_owned(),
            kind: IssueActionKind::Resolve {
                resolution_frontier: vec![r1.to_string()],
                fixed_descendants: vec![r2.to_string()],
                reason: "fixed in v1.1.0".to_owned(),
            },
        },
        5_000,
    )
    .unwrap();
    assert_eq!(resolved.workflow, IssueWorkflow::Resolved);

    // 1. Late evidence from r2 at/before resolution boundary -> NOT a regression.
    let late = IssueEvidence {
        occurrence_id: "occ-late".to_owned(),
        event_time_ns: 4_000,
        release_id: Some(r2.to_string()),
        ancestry: AncestryStatus::Known,
        error_code: None,
    };
    let d_late = regresses(&resolved, &late, &graph);
    assert!(!d_late.eligible);

    // 2. Concurrent branch v9.9.9 (not descending from fix frontier r2) -> NOT a regression
    //    (proves partial order, NEVER lexical version sorting!).
    let conc = IssueEvidence {
        occurrence_id: "occ-conc".to_owned(),
        event_time_ns: 6_000,
        release_id: Some(r_branch.to_string()),
        ancestry: AncestryStatus::Known,
        error_code: None,
    };
    let d_conc = regresses(&resolved, &conc, &graph);
    assert!(!d_conc.eligible);
    assert!(d_conc.ancestry_known);

    // 3. Unknown ancestry after resolution boundary -> surfaced visibly (`ancestry_known = false`).
    let unk = IssueEvidence {
        occurrence_id: "occ-unk".to_owned(),
        event_time_ns: 6_500,
        release_id: Some(r_missing.to_string()),
        ancestry: AncestryStatus::Known,
        error_code: None,
    };
    let d_unk = regresses(&resolved, &unk, &graph);
    assert!(d_unk.eligible);
    assert!(!d_unk.ancestry_known);

    // 4. Qualifying regression on r2 after resolution reopens issue; duplicate occurrence is a no-op.
    let reg = IssueEvidence {
        occurrence_id: "occ-reg".to_owned(),
        event_time_ns: 7_000,
        release_id: Some(r2.to_string()),
        ancestry: AncestryStatus::Known,
        error_code: None,
    };
    let (reopened, d_reg) = ingest_issue_evidence(&resolved, &reg, &graph).unwrap();
    assert!(d_reg.eligible);
    assert_eq!(reopened.workflow, IssueWorkflow::Open);
    let (dup_state, d_dup) = ingest_issue_evidence(&reopened, &reg, &graph).unwrap();
    assert!(!d_dup.eligible);
    assert_eq!(dup_state, reopened);

    // 5. Idempotent command replay + stale expected_version conflict.
    let replay = apply_issue_action(
        &resolved,
        IssueAction {
            command_id: "cmd-res-1".to_owned(),
            expected_version: 1,
            actor: "alice".to_owned(),
            kind: IssueActionKind::Resolve {
                resolution_frontier: vec![r1.to_string()],
                fixed_descendants: vec![r2.to_string()],
                reason: "fixed in v1.1.0".to_owned(),
            },
        },
        5_000,
    )
    .unwrap();
    assert_eq!(replay.version, resolved.version);
    assert!(matches!(
        apply_issue_action(
            &resolved,
            IssueAction {
                command_id: "cmd-stale".to_owned(),
                expected_version: 1, // stale, current is 2
                actor: "alice".to_owned(),
                kind: IssueActionKind::Reopen {
                    reason: "reopen".to_owned()
                },
            },
            6_000,
        ),
        Err(WorkflowError::Conflict {
            current_version: Some(2),
            ..
        })
    ));

    // 6. Hard bounds: <=128 gaps & <=1024 commands per group (`O37-1`).
    let mut bounded =
        Issue::new(test_id(27), org, proj, 1, [0x77u8; 32], "BoundErr", 1_000).unwrap();
    for i in 0..MAX_GAPS_PER_GROUP {
        bounded = apply_issue_action(
            &bounded,
            IssueAction {
                command_id: format!("gap-cmd-{i}"),
                expected_version: bounded.version,
                actor: "sys".to_owned(),
                kind: IssueActionKind::RecordGap {
                    gap: IssueGap {
                        gap_id: format!("g-{i}"),
                        from_ns: 100,
                        through_ns: 200,
                        reason: "expired".to_owned(),
                    },
                },
            },
            2_000 + i as i64,
        )
        .unwrap();
    }
    let gap_overflow = apply_issue_action(
        &bounded,
        IssueAction {
            command_id: "gap-cmd-overflow".to_owned(),
            expected_version: bounded.version,
            actor: "sys".to_owned(),
            kind: IssueActionKind::RecordGap {
                gap: IssueGap {
                    gap_id: "g-overflow".to_owned(),
                    from_ns: 100,
                    through_ns: 200,
                    reason: "expired".to_owned(),
                },
            },
        },
        9_999,
    );
    assert!(matches!(gap_overflow, Err(WorkflowError::Quota(_))));

    // Fill up to 1024 commands total, then verify 1025th fails with Quota.
    for i in MAX_GAPS_PER_GROUP..MAX_COMMANDS_PER_GROUP {
        bounded = apply_issue_action(
            &bounded,
            IssueAction {
                command_id: format!("own-cmd-{i}"),
                expected_version: bounded.version,
                actor: "alice".to_owned(),
                kind: IssueActionKind::AssignOwner {
                    owner: Some("bob".to_owned()),
                },
            },
            10_000 + i as i64,
        )
        .unwrap();
    }
    assert_eq!(bounded.commands.len(), MAX_COMMANDS_PER_GROUP);
    let cmd_overflow = apply_issue_action(
        &bounded,
        IssueAction {
            command_id: "own-cmd-overflow".to_owned(),
            expected_version: bounded.version,
            actor: "alice".to_owned(),
            kind: IssueActionKind::AssignOwner { owner: None },
        },
        99_999,
    );
    assert!(matches!(cmd_overflow, Err(WorkflowError::Quota(_))));

    // 7. Per-record IssueBook (`O84-2`, `O85-2`): O(1) per-record write & lookup.
    let mut book = IssueBook::new();
    let written = book.put(&reopened).unwrap();
    assert!(written > 0);
    assert_eq!(
        book.find_by_fingerprint(&org.to_string(), &proj.to_string(), fp)
            .unwrap()
            .unwrap()
            .id,
        reopened.id
    );
}

// obligation: O18-1, O93-1
#[test]
fn release_service_view_active_policies_only_and_server_token_forbids_org_admin() {
    let org = test_id(30);
    let proj = test_id(31);
    let rel = test_id(32);

    // Server token holding org.admin MUST be forbidden (`O93-1`).
    let mut bad_caps = BTreeSet::new();
    bad_caps.insert("release.write".to_owned());
    bad_caps.insert("org.admin".to_owned());
    let bad_grant = ReleaseWriteGrant {
        principal_id: "srv-tok".to_owned(),
        is_server_token: true,
        org_id: org.to_string(),
        project_id: proj.to_string(),
        capabilities: bad_caps,
    };
    let mut graph = ReleaseGraph::new();
    assert!(matches!(
        register_release(
            &mut graph,
            &bad_grant,
            rel,
            org,
            proj,
            "1.0.0",
            vec![],
            1_000
        ),
        Err(WorkflowError::Forbidden(_))
    ));

    // Valid narrow project-scoped release.write grant succeeds and records deploy timestamp.
    let mut ok_caps = BTreeSet::new();
    ok_caps.insert("release.write".to_owned());
    let ok_grant = ReleaseWriteGrant {
        principal_id: "srv-tok".to_owned(),
        is_server_token: true,
        org_id: org.to_string(),
        project_id: proj.to_string(),
        capabilities: ok_caps,
    };
    register_release(
        &mut graph,
        &ok_grant,
        rel,
        org,
        proj,
        "1.0.0",
        vec![],
        1_000,
    )
    .unwrap();
    let updated = record_deploy(
        &mut graph,
        &ok_grant,
        &rel.to_string(),
        DeployRecord {
            deploy_id: "dep-1".to_owned(),
            service: "billing".to_owned(),
            environment: "prod".to_owned(),
            deployed_at_ns: 2_000,
            actor: "srv-tok".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(updated.deploy_timestamps_ns.len(), 1);

    // O18-1: service release list comes strictly from active source policies, NOT release registry!
    let builds = vec![
        ActiveSourceBuild {
            org_id: org.to_string(),
            project_id: proj.to_string(),
            service: "billing".to_owned(),
            environment: "prod".to_owned(),
            build_version: "2.0.0-active".to_owned(),
            source_active: true,
            first_seen_ns: 10,
            last_seen_ns: 20,
        },
        ActiveSourceBuild {
            org_id: org.to_string(),
            project_id: proj.to_string(),
            service: "billing".to_owned(),
            environment: "prod".to_owned(),
            build_version: "1.0.0".to_owned(),
            source_active: false, // revoked source -> excluded from active service view
            first_seen_ns: 5,
            last_seen_ns: 15,
        },
    ];
    let list = derive_service_releases(&org.to_string(), &proj.to_string(), "billing", &builds);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].build_version, "2.0.0-active");
}

// obligation: C07-5, D9-6, O26-1, P-ingest-2, R06-1, R12-1, O84-2, O85-2
#[test]
fn job_reducer_dst_gap_fold_clock_skew_immutable_terminal_and_health_separation() {
    // 1. DST spring-forward gap in America/New_York: 2024-03-10 02:30:00 does NOT exist!
    let shifted = resolve_schedule_keys(
        "America/New_York",
        2024,
        3,
        10,
        2,
        30,
        0,
        DstGapPolicy::ShiftForward,
        DstFoldPolicy::First,
    )
    .unwrap();
    assert_eq!(shifted.len(), 1);
    assert_eq!(shifted[0].fold, 0);
    let skipped = resolve_schedule_keys(
        "America/New_York",
        2024,
        3,
        10,
        2,
        30,
        0,
        DstGapPolicy::Skip,
        DstFoldPolicy::First,
    )
    .unwrap();
    assert!(skipped.is_empty());

    // 2. DST fall-back fold in America/New_York: 2024-11-03 01:30:00 occurs TWICE (fold 0 & 1)!
    let both_folds = resolve_schedule_keys(
        "America/New_York",
        2024,
        11,
        3,
        1,
        30,
        0,
        DstGapPolicy::ShiftForward,
        DstFoldPolicy::Both,
    )
    .unwrap();
    assert_eq!(both_folds.len(), 2);
    assert_eq!(both_folds[0].fold, 0);
    assert_eq!(both_folds[1].fold, 1);
    assert_eq!(
        both_folds[1].utc_instant_ns - both_folds[0].utc_instant_ns,
        3600 * 1_000_000_000
    );
    // Roundtrip wire format
    let parsed = ScheduleKey::parse_wire(&both_folds[1].to_wire()).unwrap();
    assert_eq!(parsed, both_folds[1]);

    // 3. Absent SDK data -> Unknown health (`D9-6`).
    let state = JobState::new("job-nightly");
    assert_eq!(state.current_health, JobHealth::Unknown);
    assert!(state.is_missed(
        &both_folds[0],
        DEFAULT_GRACE_NS,
        both_folds[0].utc_instant_ns + DEFAULT_GRACE_NS + 1
    ));

    // 4. Clock skew rejection (`O26-1`).
    let ref_now = both_folds[0].utc_instant_ns;
    let skewed = JobAttemptEvent {
        job_id: "job-nightly".to_owned(),
        run_id: "run-1".to_owned(),
        attempt_id: "att-1".to_owned(),
        schedule_key: both_folds[0].to_wire(),
        producer_epoch: "ep-1".to_owned(),
        sequence: 1,
        ordinal: 1,
        observed_ns: ref_now + DEFAULT_MAX_CLOCK_SKEW_NS + 1,
        state: AttemptState::Started,
        terminal_ns: None,
        cause_trace: None,
        cause_error: None,
    };
    assert!(matches!(
        validate_clock_skew(&skewed, ref_now, DEFAULT_MAX_CLOCK_SKEW_NS),
        Err(WorkflowError::Invalid(_))
    ));

    // 5. Run with attempt 1 failing, then attempt 2 succeeding -> RunStatus::Recovered,
    //    failed attempt preserved, current_health == Healthy, historical_failures == 1 (`D9-6`, `R12-1`).
    let att1_fail = JobAttemptEvent {
        job_id: "job-nightly".to_owned(),
        run_id: "run-1".to_owned(),
        attempt_id: "att-1".to_owned(),
        schedule_key: both_folds[0].to_wire(),
        producer_epoch: "ep-1".to_owned(),
        sequence: 2,
        ordinal: 1,
        observed_ns: ref_now,
        state: AttemptState::Failed,
        terminal_ns: Some(ref_now + 5_000),
        cause_trace: Some("tr-1".to_owned()),
        cause_error: Some("err-1".to_owned()),
    };
    assert_eq!(
        validate_proposal(
            &state,
            &att1_fail,
            ref_now + 6_000,
            DEFAULT_MAX_CLOCK_SKEW_NS
        )
        .unwrap(),
        ReduceOutcome::Applied
    );
    let (s1, out1) = reduce_job_event(&state, &att1_fail).unwrap();
    assert_eq!(out1, ReduceOutcome::Applied);
    assert_eq!(s1.current_health, JobHealth::Failing);
    assert_eq!(s1.historical_failures, 1);

    // Replaying earlier Started event for already-terminal attempt -> idempotent Duplicate (`O26-1`).
    let att1_late_start = JobAttemptEvent {
        sequence: 1,
        state: AttemptState::Started,
        terminal_ns: None,
        ..att1_fail.clone()
    };
    let (s1_dup, out_dup) = reduce_job_event(&s1, &att1_late_start).unwrap();
    assert_eq!(out_dup, ReduceOutcome::Duplicate);
    assert_eq!(s1_dup, s1);

    // Conflicting terminal state on immutable terminal attempt rejected at BOTH proposal & apply (`P-ingest-2`).
    let att1_rewrite = JobAttemptEvent {
        sequence: 3,
        state: AttemptState::Succeeded,
        terminal_ns: Some(ref_now + 6_000),
        ..att1_fail.clone()
    };
    assert!(matches!(
        validate_proposal(
            &s1,
            &att1_rewrite,
            ref_now + 7_000,
            DEFAULT_MAX_CLOCK_SKEW_NS
        ),
        Err(WorkflowError::Conflict { .. })
    ));
    assert!(matches!(
        reduce_job_event(&s1, &att1_rewrite),
        Err(WorkflowError::Conflict { .. })
    ));

    // Attempt 2 starts (overlap policy check while running), then succeeds -> Recovered!
    let att2_start = JobAttemptEvent {
        job_id: "job-nightly".to_owned(),
        run_id: "run-1".to_owned(),
        attempt_id: "att-2".to_owned(),
        schedule_key: both_folds[0].to_wire(),
        producer_epoch: "ep-1".to_owned(),
        sequence: 1,
        ordinal: 2,
        observed_ns: ref_now + 10_000,
        state: AttemptState::Started,
        terminal_ns: None,
        cause_trace: None,
        cause_error: None,
    };
    let (s2, _) = reduce_job_event(&s1, &att2_start).unwrap();
    assert_eq!(
        s2.evaluate_overlap(OverlapPolicy::Skip),
        OverlapDecision::Skip
    );
    assert_eq!(
        s2.evaluate_overlap(OverlapPolicy::Replace),
        OverlapDecision::CancelActiveAndStart
    );

    let att2_ok = JobAttemptEvent {
        sequence: 2,
        state: AttemptState::Succeeded,
        terminal_ns: Some(ref_now + 20_000),
        ..att2_start
    };
    let (s3, _) = reduce_job_event(&s2, &att2_ok).unwrap();
    assert_eq!(s3.runs.len(), 1, "retries do not double-count runs");
    assert_eq!(s3.runs["run-1"].status, RunStatus::Recovered);
    assert_eq!(s3.runs["run-1"].failed_attempt_count, 1);
    assert_eq!(s3.attempts["att-1"].effective_state(), AttemptState::Failed);
    assert_eq!(s3.current_health, JobHealth::Healthy);
    assert_eq!(s3.historical_failures, 1);

    // Per-record JobBook (`O84-2`, `O85-2`).
    let mut jbook = JobBook::new();
    jbook.put("org-1", "proj-1", &s3).unwrap();
    assert_eq!(
        jbook
            .get("org-1", "proj-1", "job-nightly")
            .unwrap()
            .unwrap(),
        s3
    );
}
