// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `sp_artifacts::{profiles, traces}` (`C04-2`, `D9-3`, `D10.2-1`, `R06-1`).

use sp_artifacts::profiles::{
    CapabilityRecord, LinkCorrelation, ProfileAuthorizer, ProfileLinkResolver, ProfilePage,
    ProfileReference, ProfileScanner, ProfileService, ProfileWindow, REASON_MISSING_CHUNK,
    ResolvedReference,
};
use sp_artifacts::traces::{
    Evidence, LATE_AFTER_NS, ProducerLoss, TraceError, analyze, critical_path,
    evaluate_error_export,
};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    Capability, CapabilityStatus, ClockDomain, ClockStamp, Code, ErrorOccurrence, ExceptionGraph,
    ExceptionNode, Fault, Id, ProfileChunk, ProfileFrame, ProfileInterval, ProfileNativeDomain,
    ProfileSample, ProfileStack, Signal, Span, SpanId, SpanLink, SpanStatus,
};

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).expect("nonzero id")
}

fn sid(b: u8) -> SpanId {
    SpanId::from_bytes([b; 8]).expect("nonzero span id")
}

fn mono_stamp(host: Id, wall_ns: i64, mono_ns: u64, uncertainty_ns: u64) -> ClockStamp {
    ClockStamp {
        wall_ns,
        mono_ns,
        domain: ClockDomain::HostMonotonic { host },
        uncertainty_ns,
    }
}

fn make_span(
    trace_id: Id,
    span_id: SpanId,
    parent: Option<SpanId>,
    kind: &str,
    op: &str,
    start: ClockStamp,
    end: Option<ClockStamp>,
) -> Span {
    Span {
        trace_id,
        span_id,
        parent_span_id: parent,
        kind: kind.to_owned(),
        operation: op.to_owned(),
        start,
        end,
        status: SpanStatus::Ok,
        dependency_alias: None,
        links: Vec::new(),
        sample_probability_bits: 1.0f64.to_bits(),
        sampled: true,
        job_run_id: None,
        replay_id: None,
        profile_id: None,
    }
}

// obligation: D9-3
// obligation: R06-1
#[test]
fn trace_critical_path_concurrency_clock_uncertainty_dependency_links_loss_and_missing() {
    let trace = id(1);
    let host_a = id(10);
    let host_b = id(11);

    // Root [0..100ms] with two parallel children:
    //   c_fast [10..30ms] (parallel off-path sibling)
    //   c_slow [10..90ms] (client dependency boundary -> on critical path!)
    //   c_async [20..95ms] (consumer -> async off-path!)
    let root = make_span(
        trace,
        sid(1),
        None,
        "server",
        "GET /orders",
        mono_stamp(host_a, 1_000_000_000, 0, 0),
        Some(mono_stamp(host_a, 1_100_000_000, 100_000_000, 0)),
    );
    let c_fast = make_span(
        trace,
        sid(2),
        Some(sid(1)),
        "internal",
        "cache_check",
        mono_stamp(host_a, 1_010_000_000, 10_000_000, 0),
        Some(mono_stamp(host_a, 1_030_000_000, 30_000_000, 0)),
    );
    let mut c_slow = make_span(
        trace,
        sid(3),
        Some(sid(1)),
        "client",
        "SELECT orders",
        mono_stamp(host_a, 1_010_000_000, 10_000_000, 0),
        Some(mono_stamp(host_a, 1_090_000_000, 90_000_000, 0)),
    );
    c_slow.dependency_alias = Some("orders-db".to_owned());
    let c_async = make_span(
        trace,
        sid(4),
        Some(sid(1)),
        "consumer",
        "audit_async",
        mono_stamp(host_a, 1_020_000_000, 20_000_000, 0),
        Some(mono_stamp(host_a, 1_095_000_000, 95_000_000, 0)),
    );

    let res = critical_path(&[root.clone(), c_fast, c_slow.clone(), c_async]).expect("analyze");
    assert!(res.complete);
    assert_eq!(res.trees.len(), 1);
    let segs = &res.trees[0].segments;
    // Critical path is root -> c_slow (c_fast is parallel off-path, c_async is async off-path)
    assert_eq!(segs.len(), 2);
    assert_eq!(segs[0].span_id, sid(1).to_string());
    assert_eq!(segs[0].parallel_siblings_off_path, 1);
    assert_eq!(segs[0].async_children_off_path, 1);
    assert_eq!(segs[0].self_time.min_ns, 20_000_000);
    assert_eq!(segs[1].span_id, sid(3).to_string());

    // Dependency boundary flagged on leaf client span with dependency_alias
    let slow_report = res
        .spans
        .iter()
        .find(|s| s.span_id == sid(3).to_string())
        .unwrap();
    assert!(
        slow_report
            .flags
            .contains(&"dependency_boundary".to_owned())
    );

    // Cross-domain clock uncertainty + orphan (missing parent) + unresolved link + late span + producer loss
    let mut orphan = make_span(
        trace,
        sid(5),
        Some(sid(99)), // missing parent!
        "internal",
        "orphan_op",
        mono_stamp(host_b, 1_005_000_000, 500, 5_000_000),
        Some(mono_stamp(host_b, 1_045_000_000, 40_000_500, 5_000_000)),
    );
    orphan.links.push(SpanLink {
        trace_id: trace,
        span_id: sid(88),
    });

    let ev = Evidence {
        reported_wall_ns: vec![1_100_000_100, 1_045_000_000 + LATE_AFTER_NS + 1],
        losses: vec![ProducerLoss {
            source: id(70).to_string(),
            producer: id(71).to_string(),
            start_ns: 1_000_000_000,
            end_ns: 1_050_000_000,
            reason: "queue_full".to_owned(),
            count: 3,
        }],
    };
    let res2 = analyze(&[root, orphan], &ev).expect("analyze with evidence");
    assert!(!res2.complete);
    assert!(res2.unlike_clock_domains);
    assert!(res2.reasons.contains(&"missing_parent".to_owned()));
    assert!(res2.reasons.contains(&"link_unresolved".to_owned()));
    assert!(res2.reasons.contains(&"late_spans".to_owned()));
    assert!(res2.reasons.contains(&"producer_loss".to_owned()));
    assert_eq!(res2.trees.len(), 2);
    assert!(res2.trees[1].orphan);

    // Empty / mixed traces rejected cleanly
    assert_eq!(critical_path(&[]).unwrap_err(), TraceError::NoSpans);

    // Error occurrence exports independently of trace sampling (D9-3)
    let err_occ = ErrorOccurrence {
        occurrence_id: id(80),
        exception_class: "TypeError".to_owned(),
        mechanism: "unhandled".to_owned(),
        frames: Vec::new(),
        exception_graph: Some(ExceptionGraph {
            nodes: vec![ExceptionNode {
                id: 0,
                exception_class: "TypeError".to_owned(),
                frames: Vec::new(),
                context_suppressed: false,
            }],
            edges: Vec::new(),
            reasons: Vec::new(),
        }),
        template_id: None,
        code: None,
        build_id: id(81),
        release_id: None,
        handled: false,
        fatal: false,
        trace_id: Some(trace),
        span_id: Some(sid(1)),
        replay_id: None,
        profile_id: None,
        run_id: None,
    };
    let dec = evaluate_error_export(&err_occ, Some(false));
    assert!(
        dec.export,
        "error occurrence must export even when trace was sampled out"
    );
    assert!(dec.trace_sampled_out);
}

struct StubProfileAuth;
impl ProfileAuthorizer for StubProfileAuth {
    fn revalidate(&self, _scope: &Scope) -> Result<(), Fault> {
        Ok(())
    }
}

struct StubProfileScanner {
    pages: Vec<ProfilePage>,
}
impl ProfileScanner for StubProfileScanner {
    fn scan_profile(
        &self,
        _scope: &Scope,
        _profile_id: Id,
        _window: &ProfileWindow,
    ) -> Result<Vec<ProfilePage>, Fault> {
        Ok(self.pages.clone())
    }
}

struct StubLinkResolver {
    allowed_project: Id,
}
impl ProfileLinkResolver for StubLinkResolver {
    fn resolve(
        &self,
        scope: &Scope,
        refs: &[ProfileReference],
    ) -> Result<Vec<ResolvedReference>, Fault> {
        Ok(refs
            .iter()
            .map(|r| {
                if r.project_id == self.allowed_project
                    && scope.allows(r.project_id, Permission::TelemetryRead)
                {
                    ResolvedReference {
                        reference: Some(r.clone()),
                        available: true,
                    }
                } else {
                    // Missing and unauthorized targets are indistinguishable (C04-2)
                    ResolvedReference {
                        reference: None,
                        available: false,
                    }
                }
            })
            .collect())
    }
}

fn make_cap(domain: ClockDomain, runtime: &str, method: &str) -> Capability {
    Capability {
        runtime: runtime.to_owned(),
        version: "1.0".to_owned(),
        build_id: id(60),
        os: "linux".to_owned(),
        arch: "amd64".to_owned(),
        signal: Signal::ProfileChunk,
        method: method.to_owned(),
        status: CapabilityStatus::Supported,
        reason_code: "ok".to_owned(),
        frame_coverage: "full".to_owned(),
        thread_coverage: "all".to_owned(),
        clock_domain: domain,
        expires_ns: 2_000_000_000_000_000_000,
        acquisition_scope: None,
    }
}

// obligation: C04-2
// obligation: D10.2-1
#[test]
fn profile_assembly_native_capabilities_pagination_and_independent_link_auth() {
    let org = id(40);
    let project = id(41);
    let other_project = id(42);
    let user = id(43);
    let profile_id = id(44);
    let process_id = id(45);
    let host_id = id(46);
    let boot_id = id(47);
    let cap_cpu = id(48);
    let cap_offcpu = id(49);
    let cap_runq = id(50);

    let domain = ClockDomain::BootMonotonic {
        host: host_id,
        boot: boot_id,
    };
    let clock = ClockStamp {
        wall_ns: 1_000_000_000,
        mono_ns: 1_000_000,
        domain: domain.clone(),
        uncertainty_ns: 0,
    };

    let chunk1 = ProfileChunk {
        profile_id,
        process_id,
        capability_id: cap_cpu,
        method: "native_cpu".to_owned(),
        units: "nanoseconds".to_owned(),
        requested_interval_ns: Some(10_000_000),
        start_ns: 1_000_000_000,
        end_ns: 1_010_000_000,
        clock: clock.clone(),
        frames: vec![ProfileFrame {
            module_id: "app".to_owned(),
            function: "work".to_owned(),
            artifact_id: String::new(),
            offset: 16,
            reason: None,
        }],
        stacks: vec![ProfileStack { frames: vec![0] }],
        samples: vec![
            ProfileSample {
                at_ns: 1_001_000,
                stack: 0,
                count: 10,
                thread: "main".to_owned(),
                native: None,
            },
            ProfileSample {
                at_ns: 1_002_000,
                stack: 0,
                count: 5,
                thread: "main".to_owned(),
                native: None,
            },
        ],
        intervals: vec![ProfileInterval {
            start_ns: 1_003_000,
            end_ns: 1_005_000,
            stack: Some(0),
            kind: "blocked".to_owned(),
            correction: false,
        }],
        loss: 0,
        truncated: false,
        native_domain: Some(ProfileNativeDomain { host_id, boot_id }),
        policy_revision: Some(1),
        sequence: Some(1),
        complete: Some(false),
        native_capabilities: vec![cap_cpu, cap_offcpu, cap_runq],
        native_loss: Vec::new(),
    };

    // Sequence 3 (skipping sequence 2 -> triggers REASON_MISSING_CHUNK)
    let mut chunk3 = chunk1.clone();
    chunk3.sequence = Some(3);
    chunk3.complete = Some(true);
    chunk3.samples = vec![ProfileSample {
        at_ns: 1_006_000,
        stack: 0,
        count: 7,
        thread: "main".to_owned(),
        native: None,
    }];
    chunk3.intervals.clear();

    let explicit_link = ProfileReference {
        project_id: project,
        build_id: id(60),
        kind: "replay".to_owned(),
        id: id(61),
        correlation: LinkCorrelation::Explicit,
    };
    let inferred_denied_link = ProfileReference {
        project_id: other_project,
        build_id: id(60),
        kind: "replay".to_owned(),
        id: id(62),
        correlation: LinkCorrelation::TimeOverlapInference,
    };

    let page = ProfilePage {
        project,
        source: id(55),
        chunks: vec![chunk1, chunk3],
        capabilities: vec![
            CapabilityRecord {
                id: cap_cpu,
                value: make_cap(domain.clone(), "native_linux", "native_cpu"),
            },
            CapabilityRecord {
                id: cap_offcpu,
                value: make_cap(domain.clone(), "native_linux", "native_offcpu"),
            },
            CapabilityRecord {
                id: cap_runq,
                value: make_cap(domain, "native_linux", "native_runqueue_split"),
            },
        ],
        loss: Vec::new(),
        links: vec![explicit_link.clone(), inferred_denied_link],
        watermarks: Vec::new(),
        complete: true,
    };

    let svc = ProfileService::new(
        StubProfileScanner { pages: vec![page] },
        StubProfileAuth,
        StubLinkResolver {
            allowed_project: project,
        },
        [7u8; 32],
    );

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ProfilesRead),
            (project, Permission::TelemetryRead),
        ],
        &[],
    );

    // Page 1 (max_samples = 2 -> returns 2 samples + signed next_cursor)
    let w1 = ProfileWindow {
        start_ns: 1_000_000_000,
        end_ns: 1_020_000_000,
        max_samples: 2,
        cursor: None,
        min_cursors: Vec::new(),
    };
    let view1 = svc
        .read(&scope, project, profile_id, &w1, 1000)
        .expect("page 1");
    assert_eq!(view1.samples.len(), 2);
    assert_eq!(view1.completeness, "partial");
    assert!(view1.reasons.contains(&REASON_MISSING_CHUNK.to_owned()));
    assert!(view1.next_cursor.is_some());
    // C04-2: authorized link returned with explicit correlation; unauthorized link hidden!
    assert_eq!(view1.links.len(), 2);
    assert!(view1.links[0].available);
    assert_eq!(
        view1.links[0].reference.as_ref().unwrap().correlation,
        LinkCorrelation::Explicit
    );
    assert!(!view1.links[1].available);
    assert!(view1.links[1].reference.is_none());

    // Page 2 using signed cursor -> returns blocked interval + 3rd sample
    let w2 = ProfileWindow {
        cursor: view1.next_cursor.clone(),
        ..w1.clone()
    };
    let view2 = svc
        .read(&scope, project, profile_id, &w2, 1001)
        .expect("page 2");
    assert_eq!(view2.intervals.len(), 1);
    assert_eq!(view2.blocked_ns, Some(2_000));
    assert_eq!(view2.samples.len(), 1);
    assert!(view2.next_cursor.is_none());

    // Cursor bound to visibility fingerprint/epoch: another principal cannot reuse it!
    let other_scope = issue_scope(
        org,
        id(99),
        PolicyEpoch::new(1),
        &[
            (project, Permission::ProfilesRead),
            (project, Permission::TelemetryRead),
        ],
        &[],
    );
    assert_eq!(
        svc.read(&other_scope, project, profile_id, &w2, 1001)
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    // Expired cursor refused as NotFound
    assert_eq!(
        svc.read(&scope, project, profile_id, &w2, 1000 + 20 * 60)
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    // TelemetryRead alone MUST NOT grant ProfilesRead (returns indistinguishable NotFound)
    let telemetry_only = issue_scope(
        org,
        id(98),
        PolicyEpoch::new(1),
        &[(project, Permission::TelemetryRead)],
        &[],
    );
    assert_eq!(
        svc.read(&telemetry_only, project, profile_id, &w1, 1000)
            .unwrap_err()
            .code(),
        Code::NotFound
    );
}

// obligation: D9-3
#[test]
fn trace_cycles_duplicate_ids_open_reversed_and_ambiguous_branch_under_uncertainty() {
    let trace = id(91);
    let host_a = id(92);
    let host_b = id(93);

    // Cycle: s1 -> s2 -> s1 + duplicate s3 + reversed s4 + open s5
    let s1 = make_span(
        trace,
        sid(1),
        Some(sid(2)),
        "internal",
        "a",
        mono_stamp(host_a, 1_000, 10, 0),
        Some(mono_stamp(host_a, 2_000, 20, 0)),
    );
    let s2 = make_span(
        trace,
        sid(2),
        Some(sid(1)),
        "internal",
        "b",
        mono_stamp(host_a, 1_100, 11, 0),
        Some(mono_stamp(host_a, 1_900, 19, 0)),
    );
    let s3a = make_span(
        trace,
        sid(3),
        None,
        "server",
        "dup",
        mono_stamp(host_a, 1_000, 10, 0),
        Some(mono_stamp(host_a, 2_000, 20, 0)),
    );
    let s3b = s3a.clone();
    let reversed = make_span(
        trace,
        sid(4),
        None,
        "server",
        "rev",
        mono_stamp(host_a, 2_000, 50, 0),
        Some(mono_stamp(host_a, 1_000, 10, 0)),
    );
    let open = make_span(
        trace,
        sid(5),
        None,
        "server",
        "open",
        mono_stamp(host_a, 1_000, 10, 0),
        None,
    );

    let res = critical_path(&[s1, s2, s3a, s3b, reversed, open]).expect("analyze issues");
    assert!(!res.complete);
    assert!(res.reasons.contains(&"cycle".to_owned()));
    assert!(res.reasons.contains(&"duplicate_span_id".to_owned()));
    assert!(res.reasons.contains(&"end_before_start".to_owned()));
    assert!(res.reasons.contains(&"span_open".to_owned()));

    // Mixed trace IDs refused cleanly
    let foreign = make_span(
        id(99),
        sid(9),
        None,
        "server",
        "other",
        mono_stamp(host_a, 1_000, 10, 0),
        Some(mono_stamp(host_a, 2_000, 20, 0)),
    );
    let ok_root = make_span(
        trace,
        sid(10),
        None,
        "server",
        "root",
        mono_stamp(host_a, 1_000, 0, 0),
        Some(mono_stamp(host_a, 10_000, 9_000, 0)),
    );
    assert_eq!(
        critical_path(&[ok_root.clone(), foreign]).unwrap_err(),
        TraceError::MixedTraces
    );

    // Ambiguous critical branch when two cross-domain children overlap under clock uncertainty
    let ch1 = make_span(
        trace,
        sid(11),
        Some(sid(10)),
        "internal",
        "branch1",
        mono_stamp(host_b, 2_000, 0, 2_000),
        Some(mono_stamp(host_b, 7_000, 5_000, 2_000)),
    );
    let ch2 = make_span(
        trace,
        sid(12),
        Some(sid(10)),
        "internal",
        "branch2",
        mono_stamp(host_b, 2_000, 0, 2_000),
        Some(mono_stamp(host_b, 7_500, 5_500, 2_000)),
    );
    let amb = critical_path(&[ok_root, ch1, ch2]).expect("ambiguous analysis");
    assert!(
        amb.reasons
            .contains(&"critical_branch_ambiguous".to_owned())
    );
    assert!(amb.trees[0].segments.iter().any(|s| s.ambiguous));
}
