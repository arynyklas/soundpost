// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Cross-entity link resolution (`C04-2`) and ingest freshness (`D6-13`) production tests.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::collections::BTreeSet;

use sp_app::{
    CorrelationAnchor, CorrelationCandidate, FreshnessPolicy, FreshnessTracker,
    FreshnessUnknownReason, LinkCorrelationKind, LinkResolutionStatus, LinkResolver,
    LinkTargetKind, LinkTargetSpec, OsRng, SetLinkTargetStore, SignalHealthStatus, SlotCursors,
    correlate_replay_and_profile,
};
use sp_auth::password::{PasswordParams, hash_password};
use sp_auth::service::{
    AuthService, AuthStore, InMemoryAuthStore, OrgRecord, ProjectRecord, UserRecord,
};
use sp_auth::session::{SessionConfig, ThrottleConfig};
use sp_auth::token::TokenHashKey;
use sp_auth::{Permission, SourceName};
use sp_model::{Id, Payload, Record, RouteSlot, Signal};
use sp_sim::{Seed, SimClock, SimRng, Wall};

fn id_from_u8(v: u8) -> Id {
    let mut b = [0u8; 16];
    b[15] = v;
    Id::from_bytes(b).expect("non-zero id")
}

// obligation: C04-2
#[test]
fn link_resolution_authorizes_independently_hides_missing_and_distinguishes_correlation() {
    let clock = SimClock::new(Wall::from_nanos(1_700_000_000_000_000_000));
    let mut rng = SimRng::new(Seed(42));

    let org_a = id_from_u8(1);
    let org_b = id_from_u8(2);
    let proj_a = id_from_u8(10);
    let proj_b = id_from_u8(11);
    let proj_other_org = id_from_u8(12);
    let user_id = id_from_u8(20);

    let allowed_raw = SourceName::new("audit-raw").expect("valid source name");
    let forbidden_raw = SourceName::new("secret-raw").expect("valid source name");

    let mut store = InMemoryAuthStore::new();
    let pw_hash = hash_password(
        "correct-horse-battery-staple-123",
        PasswordParams::fast_for_tests(),
        &mut rng,
    )
    .expect("hash password");
    store
        .put_user(UserRecord {
            id: user_id,
            email: "analyst@example.test".to_owned(),
            password_hash: Some(pw_hash),
            is_instance_admin: false,
            disabled: false,
            totp_secret: None,
            last_totp_step: None,
            recovery_hashes: Vec::new(),
        })
        .expect("put user");

    let mut org = OrgRecord::new(org_a);
    let mut restricted_sources = BTreeSet::new();
    restricted_sources.insert(allowed_raw.clone());
    restricted_sources.insert(forbidden_raw.clone());
    org.projects.insert(
        proj_a,
        ProjectRecord {
            id: proj_a,
            retired: false,
            restricted_raw_sources: restricted_sources,
        },
    );
    org.projects.insert(
        proj_b,
        ProjectRecord {
            id: proj_b,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    org.members.insert(user_id);
    // Grant telemetry.read, replay.read, profiles.read, and raw.read ONLY on proj_a (NOT proj_b),
    // plus named source-reader grant ONLY for "audit-raw" (NOT "secret-raw").
    let mut perms_a = BTreeSet::new();
    perms_a.insert(Permission::TelemetryRead);
    perms_a.insert(Permission::ReplayRead);
    perms_a.insert(Permission::ProfilesRead);
    perms_a.insert(Permission::RawRead);
    org.direct_grants.insert((user_id, proj_a), perms_a);
    let mut reader_sources = BTreeSet::new();
    reader_sources.insert(allowed_raw.clone());
    org.source_reader_grants
        .insert((user_id, proj_a), reader_sources);
    store.put_org(org).expect("put org");

    let mut auth = AuthService::new(
        store,
        TokenHashKey::from_bytes([7u8; 32]),
        SessionConfig::default(),
        ThrottleConfig::default(),
    );
    let issued = auth
        .login_local(
            "analyst@example.test",
            "correct-horse-battery-staple-123",
            None,
            None,
            None,
            None,
            &clock,
            &mut rng,
        )
        .expect("login");
    let cred = auth
        .authenticate_session(issued.token.expose(), &clock)
        .expect("authenticate session");
    let scope = auth
        .authorize(&cred, org_a, &[proj_a], Permission::TelemetryRead, &clock)
        .expect("authorize scope");

    // Populate backing existence store with targets across proj_a, proj_b, and org_b.
    let mut targets_store = SetLinkTargetStore::new();
    let existing_span_a = id_from_u8(100);
    let missing_span_a = id_from_u8(101);
    let unauth_span_b = id_from_u8(102);
    let foreign_org_span = id_from_u8(103);
    let allowed_raw_log = id_from_u8(104);
    let forbidden_raw_log = id_from_u8(105);

    targets_store.insert(org_a, proj_a, LinkTargetKind::Span, existing_span_a);
    targets_store.insert(org_a, proj_b, LinkTargetKind::Span, unauth_span_b);
    targets_store.insert(
        org_b,
        proj_other_org,
        LinkTargetKind::Span,
        foreign_org_span,
    );
    targets_store.insert(org_a, proj_a, LinkTargetKind::Log, allowed_raw_log);
    targets_store.insert(org_a, proj_a, LinkTargetKind::Log, forbidden_raw_log);

    // 1. Resolve a mixed batch of links independently against `scope`.
    let specs = vec![
        LinkTargetSpec {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Span,
            target_id: existing_span_a,
            restricted_source: None,
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_window: None,
        },
        LinkTargetSpec {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Span,
            target_id: missing_span_a,
            restricted_source: None,
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_window: None,
        },
        LinkTargetSpec {
            org: org_a,
            project: proj_b,
            kind: LinkTargetKind::Span,
            target_id: unauth_span_b,
            restricted_source: None,
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_window: None,
        },
        LinkTargetSpec {
            org: org_b,
            project: proj_other_org,
            kind: LinkTargetKind::Span,
            target_id: foreign_org_span,
            restricted_source: None,
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_window: None,
        },
        LinkTargetSpec {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Log,
            target_id: allowed_raw_log,
            restricted_source: Some(allowed_raw.clone()),
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_window: None,
        },
        LinkTargetSpec {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Log,
            target_id: forbidden_raw_log,
            restricted_source: Some(forbidden_raw.clone()),
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_window: None,
        },
    ];

    let resolved = LinkResolver::resolve_links(&scope, &specs, &targets_store);
    assert_eq!(resolved.len(), 6);

    // Authorized existing span resolves.
    assert!(matches!(
        resolved[0].outcome,
        LinkResolutionStatus::Resolved {
            kind: LinkTargetKind::Span,
            correlation: LinkCorrelationKind::ExplicitDirect,
            overlap_start_ns: None,
            overlap_end_ns: None,
            ..
        }
    ));
    // Missing, unauthorized project, cross-org, and unauthorized named-raw targets are ALL
    // `Unavailable` with byte-for-byte identical serialized outcome JSON (zero existence oracle).
    assert_eq!(resolved[1].outcome, LinkResolutionStatus::Unavailable);
    assert_eq!(resolved[2].outcome, LinkResolutionStatus::Unavailable);
    assert_eq!(resolved[3].outcome, LinkResolutionStatus::Unavailable);
    assert_eq!(resolved[5].outcome, LinkResolutionStatus::Unavailable);

    let missing_json = serde_json::to_string(&resolved[1].outcome).expect("serialize missing");
    let unauth_proj_json =
        serde_json::to_string(&resolved[2].outcome).expect("serialize unauth project");
    let foreign_org_json =
        serde_json::to_string(&resolved[3].outcome).expect("serialize foreign org");
    let unauth_raw_json =
        serde_json::to_string(&resolved[5].outcome).expect("serialize unauth raw");
    assert_eq!(missing_json, r#"{"status":"unavailable"}"#);
    assert_eq!(missing_json, unauth_proj_json);
    assert_eq!(missing_json, foreign_org_json);
    assert_eq!(missing_json, unauth_raw_json);

    // Restricted raw with both `raw.read` and named source grant resolves.
    assert!(matches!(
        resolved[4].outcome,
        LinkResolutionStatus::Resolved {
            kind: LinkTargetKind::Log,
            ..
        }
    ));

    // 2. Replay & profile correlation explicitly separates ExplicitDirect vs TimeOverlapInference,
    //    while independently authorizing each candidate target.
    let anchor_trace_id = id_from_u8(200);
    let direct_replay_id = id_from_u8(201);
    let overlap_profile_id = id_from_u8(202);
    let unauth_overlap_replay_id = id_from_u8(203);
    let disjoint_profile_id = id_from_u8(204);
    let other_service_profile_id = id_from_u8(205);

    targets_store.insert(org_a, proj_a, LinkTargetKind::Replay, direct_replay_id);
    targets_store.insert(org_a, proj_a, LinkTargetKind::Profile, overlap_profile_id);
    targets_store.insert(
        org_a,
        proj_b,
        LinkTargetKind::Replay,
        unauth_overlap_replay_id,
    );
    targets_store.insert(org_a, proj_a, LinkTargetKind::Profile, disjoint_profile_id);
    targets_store.insert(
        org_a,
        proj_a,
        LinkTargetKind::Profile,
        other_service_profile_id,
    );

    let anchor = CorrelationAnchor {
        entity_id: anchor_trace_id,
        service_id: "checkout-api".to_owned(),
        start_ns: 1_000,
        end_ns: 2_000,
    };
    let candidates = vec![
        // Explicit direct link via trace_id (even outside anchor window).
        CorrelationCandidate {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Replay,
            target_id: direct_replay_id,
            service_id: "checkout-api".to_owned(),
            start_ns: 5_000,
            end_ns: 6_000,
            explicit_link_ids: vec![anchor_trace_id],
            restricted_source: None,
        },
        // Time-overlap inference only (no explicit foreign key, overlapping [1500, 2000]).
        CorrelationCandidate {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Profile,
            target_id: overlap_profile_id,
            service_id: "checkout-api".to_owned(),
            start_ns: 1_500,
            end_ns: 2_500,
            explicit_link_ids: Vec::new(),
            restricted_source: None,
        },
        // Overlapping candidate in unauthorized proj_b -> collapses to Unavailable.
        CorrelationCandidate {
            org: org_a,
            project: proj_b,
            kind: LinkTargetKind::Replay,
            target_id: unauth_overlap_replay_id,
            service_id: "checkout-api".to_owned(),
            start_ns: 1_200,
            end_ns: 1_800,
            explicit_link_ids: vec![anchor_trace_id],
            restricted_source: None,
        },
        // Disjoint time window, no explicit link -> not correlated.
        CorrelationCandidate {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Profile,
            target_id: disjoint_profile_id,
            service_id: "checkout-api".to_owned(),
            start_ns: 3_000,
            end_ns: 4_000,
            explicit_link_ids: Vec::new(),
            restricted_source: None,
        },
        // Different service, overlapping time -> not correlated.
        CorrelationCandidate {
            org: org_a,
            project: proj_a,
            kind: LinkTargetKind::Profile,
            target_id: other_service_profile_id,
            service_id: "billing-worker".to_owned(),
            start_ns: 1_100,
            end_ns: 1_900,
            explicit_link_ids: Vec::new(),
            restricted_source: None,
        },
    ];

    let correlated = correlate_replay_and_profile(&scope, &anchor, &candidates, &targets_store);
    assert_eq!(correlated.len(), 3);

    match &correlated[0].outcome {
        LinkResolutionStatus::Resolved {
            target_id,
            kind,
            correlation,
            overlap_start_ns,
            overlap_end_ns,
            ..
        } => {
            assert_eq!(target_id, &direct_replay_id.to_string());
            assert_eq!(*kind, LinkTargetKind::Replay);
            assert_eq!(*correlation, LinkCorrelationKind::ExplicitDirect);
            assert_eq!(*overlap_start_ns, None);
            assert_eq!(*overlap_end_ns, None);
        }
        other => panic!("expected explicit direct replay link, got {other:?}"),
    }

    match &correlated[1].outcome {
        LinkResolutionStatus::Resolved {
            target_id,
            kind,
            correlation,
            overlap_start_ns,
            overlap_end_ns,
            ..
        } => {
            assert_eq!(target_id, &overlap_profile_id.to_string());
            assert_eq!(*kind, LinkTargetKind::Profile);
            assert_eq!(*correlation, LinkCorrelationKind::TimeOverlapInference);
            assert_eq!(overlap_start_ns.as_deref(), Some("1500"));
            assert_eq!(overlap_end_ns.as_deref(), Some("2000"));
        }
        other => panic!("expected time-overlap profile inference, got {other:?}"),
    }

    assert_eq!(correlated[2].outcome, LinkResolutionStatus::Unavailable);
    assert_eq!(
        serde_json::to_string(&correlated[2].outcome).expect("json"),
        missing_json
    );
}

// obligation: D6-13
#[test]
fn freshness_separates_cursors_counters_capabilities_and_reports_unknown_without_health() {
    let rng = OsRng;
    let org = rng.random_id();
    let project = rng.random_id();
    let source = rng.random_id();
    let producer = rng.random_id();
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let now_ns = 1_700_000_000_000_000_000u64;
    let policy = FreshnessPolicy {
        max_producer_age: Duration::from_secs(60),
        max_apply_lag: 0,
        max_index_lag: 0,
    };

    let mut tracker = FreshnessTracker::new();

    // 1. Empty tracker: absence of error records MUST be `Unknown`, NEVER `ZeroErrors`!
    let empty_report = tracker.evaluate_health(org, project, Signal::Error, 1, now_ns, policy);
    match &empty_report.health {
        SignalHealthStatus::Unknown { reasons } => {
            assert!(reasons.contains(&FreshnessUnknownReason::NoHealthyProducer));
            assert!(reasons.contains(&FreshnessUnknownReason::StaleAppliedCursor));
            assert!(reasons.contains(&FreshnessUnknownReason::StaleIndexedCursor));
        }
        other => panic!("empty tracker must report Unknown, got {other:?}"),
    }

    // 2. Distinct committed / applied / indexed cursors: committed=10, applied=8, indexed=5.
    tracker.update_cursors(slot0, 10, 8, 5);
    let cursors = tracker.slot_cursors(slot0).expect("slot 0 cursors");
    assert_eq!(
        cursors,
        SlotCursors {
            slot: 0,
            committed: 10,
            applied: 8,
            indexed: 5,
        }
    );
    assert_eq!(cursors.apply_lag(), 2);
    assert_eq!(cursors.index_lag(), 3);

    // Record a healthy metric record from producer (0 errors so far), but cursors lag behind.
    let metric_rec = Record {
        kind: Signal::Metric,
        owner_key: b"requests_total".to_vec(),
        time_ns: now_ns as i64,
        admitted_ns: now_ns,
        retain_until_ns: now_ns + 86_400_000_000_000,
        payload: Payload::Body(br#"{"name":"requests_total","value":1}"#.to_vec()),
    };
    tracker.record_admitted_batch(org, project, source, producer, &[metric_rec], now_ns);

    let lag_report = tracker.evaluate_health(org, project, Signal::Error, 10, now_ns, policy);
    assert_eq!(lag_report.producers.len(), 1);
    assert_eq!(lag_report.producers[0].captured_records, 1);
    assert_eq!(lag_report.producers[0].dropped_records, 0);
    match &lag_report.health {
        SignalHealthStatus::Unknown { reasons } => {
            assert!(!reasons.contains(&FreshnessUnknownReason::NoHealthyProducer));
            assert!(reasons.contains(&FreshnessUnknownReason::StaleAppliedCursor));
            assert!(reasons.contains(&FreshnessUnknownReason::StaleIndexedCursor));
        }
        other => panic!("lagging cursors must report Unknown, got {other:?}"),
    }

    // 3. Applied catches up to committed (10 == 10), indexed still lags (7 < 10) -> STILL Unknown!
    tracker.update_cursors(slot0, 10, 10, 7);
    let idx_lag_report = tracker.evaluate_health(org, project, Signal::Error, 10, now_ns, policy);
    match &idx_lag_report.health {
        SignalHealthStatus::Unknown { reasons } => {
            assert!(!reasons.contains(&FreshnessUnknownReason::StaleAppliedCursor));
            assert!(reasons.contains(&FreshnessUnknownReason::StaleIndexedCursor));
        }
        other => panic!("lagging indexed cursor must report Unknown, got {other:?}"),
    }

    // 4. All three cursors caught up (10, 10, 10) + healthy producer + no drops + no unsupported cap
    //    => NOW and ONLY NOW is absence of errors truthfully reported as `ZeroErrors`!
    tracker.update_cursors(slot0, 10, 10, 10);
    let healthy_report = tracker.evaluate_health(org, project, Signal::Error, 10, now_ns, policy);
    assert_eq!(healthy_report.health, SignalHealthStatus::ZeroErrors);

    // 5. Producer goes stale (> max_producer_age later) -> reverts to `Unknown`, not `ZeroErrors`.
    let later_ns = now_ns + Duration::from_secs(120).as_nanos() as u64;
    let stale_prod_report =
        tracker.evaluate_health(org, project, Signal::Error, 10, later_ns, policy);
    assert_eq!(
        stale_prod_report.health,
        SignalHealthStatus::Unknown {
            reasons: vec![FreshnessUnknownReason::NoHealthyProducer],
        }
    );

    // 6. Producer reports a `Signal::Loss` record (distinct drop counter) -> `Unknown`!
    let loss_rec = Record {
        kind: Signal::Loss,
        owner_key: b"loss-1".to_vec(),
        time_ns: now_ns as i64,
        admitted_ns: now_ns,
        retain_until_ns: now_ns + 86_400_000_000_000,
        payload: Payload::Body(br#"{"count":"17","reason":"queue_full"}"#.to_vec()),
    };
    tracker.record_admitted_batch(org, project, source, producer, &[loss_rec], now_ns);
    let drop_report = tracker.evaluate_health(org, project, Signal::Error, 10, now_ns, policy);
    assert_eq!(drop_report.producers[0].captured_records, 1);
    assert_eq!(drop_report.producers[0].dropped_records, 17);
    match &drop_report.health {
        SignalHealthStatus::Unknown { reasons } => {
            assert!(reasons.contains(&FreshnessUnknownReason::ProducerDropsObserved));
        }
        other => panic!("producer drops must yield Unknown, got {other:?}"),
    }

    // 7. Distinct unsupported-capability record (`Signal::Capability`) prevents `ZeroErrors` for
    //    that signal even on a fresh tracker with healthy producer & fresh cursors!
    let mut cap_tracker = FreshnessTracker::new();
    cap_tracker.update_cursors(slot0, 5, 5, 5);
    let cap_rec = Record {
        kind: Signal::Capability,
        owner_key: b"cap-1".to_vec(),
        time_ns: now_ns as i64,
        admitted_ns: now_ns,
        retain_until_ns: now_ns + 86_400_000_000_000,
        payload: Payload::Body(
            br#"{"signal":"error","status":"unsupported","reason_code":"no_symbol_hook"}"#.to_vec(),
        ),
    };
    cap_tracker.record_admitted_batch(org, project, source, producer, &[cap_rec], now_ns);
    assert_eq!(cap_tracker.unsupported_capabilities().len(), 1);
    assert_eq!(
        cap_tracker.unsupported_capabilities()[0].capability,
        "error"
    );
    assert_eq!(
        cap_tracker.unsupported_capabilities()[0].reason,
        "no_symbol_hook"
    );

    let cap_err_report =
        cap_tracker.evaluate_health(org, project, Signal::Error, 5, now_ns, policy);
    assert_eq!(
        cap_err_report.health,
        SignalHealthStatus::Unknown {
            reasons: vec![FreshnessUnknownReason::UnsupportedCapability],
        }
    );
    // Unaffected signal (e.g. Metric) still sees healthy producer + fresh cursors -> ZeroErrors.
    let cap_metric_report =
        cap_tracker.evaluate_health(org, project, Signal::Metric, 5, now_ns, policy);
    assert_eq!(cap_metric_report.health, SignalHealthStatus::ZeroErrors);

    // 8. When an actual error record arrives, `ErrorsObserved` reports the exact count AND
    //    preserves any freshness caveats without hiding them.
    let err_rec = Record {
        kind: Signal::Error,
        owner_key: b"err-1".to_vec(),
        time_ns: now_ns as i64,
        admitted_ns: now_ns,
        retain_until_ns: now_ns + 86_400_000_000_000,
        payload: Payload::Body(br#"{"type":"RuntimeError","fingerprint":"abc"}"#.to_vec()),
    };
    cap_tracker.record_admitted_batch(org, project, source, producer, &[err_rec], now_ns);
    let obs_report = cap_tracker.evaluate_health(org, project, Signal::Error, 5, now_ns, policy);
    assert_eq!(
        obs_report.health,
        SignalHealthStatus::ErrorsObserved {
            count: 1,
            caveats: vec![FreshnessUnknownReason::UnsupportedCapability],
        }
    );
}
