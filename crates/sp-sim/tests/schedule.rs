//! Version 2 schedule parsing and deterministic replay tests across all five Phase 2 models (Task 2.10).

use std::collections::BTreeMap;
use std::path::PathBuf;

use sp_sim::Seed;
use sp_sim::cluster::{self, Cluster, ClusterConfig, ClusterSuite};
use sp_sim::schedule::{
    ComposedEvent, ErasureEvent, EventOutcome, MembershipEvent, ReplayReport, ReplicaEvent,
    Schedule, ScheduleClaim, ScheduleEvent, ScheduleModel, SnapshotEvent,
};

fn ensure(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

/// Minimal stateful replica-model driver that applies available exogenous events and skips events whose
/// precondition is not met (e.g. delivering an absent message or applying a persist when nothing is pending).
fn replay_counts_skipped_body(c: &mut Cluster<()>) -> Result<(), String> {
    let json = r#"{
  "version": 2,
  "name": "FollowerAcksBeforePersist",
  "model": "models/replica/ThreeVoter.tla",
  "config": "FollowerAcksBeforePersist",
  "violates": "FollowerNeverAcksUnpersisted",
  "constants": {"Voters": ["v1", "v2", "v3"], "Batches": ["b1"], "MaxTerms": 1, "MaxEntries": 1},
  "events": [
    {"ev": "tick", "node": "v1"},
    {"ev": "deliver", "from": "v1", "kind": "VoteReq", "term": 1, "to": "v2"},
    {"ev": "persist_done", "node": "v1", "ok": true},
    {"ev": "deliver", "from": "v1", "kind": "VoteReq", "term": 1, "to": "v2"},
    {"ev": "drop", "from": "v1", "kind": "AppendReq", "term": 1, "to": "v3"},
    {"ev": "partition", "node": "v3"},
    {"ev": "heal", "node": "v3"}
  ]
}"#;
    let schedule = Schedule::parse(json).map_err(|e| format!("parse failed: {e}"))?;

    let node_of = |name: &str| -> u32 {
        match name {
            "v1" => 1,
            "v2" => 2,
            "v3" => 3,
            _ => 0,
        }
    };
    let mut pending_persist: BTreeMap<u32, bool> = BTreeMap::new();
    let mut driver = |cluster: &mut Cluster<()>,
                      _idx: usize,
                      ev: &ScheduleEvent|
     -> Result<EventOutcome, String> {
        let ScheduleEvent::Replica(rev) = ev else {
            return Ok(EventOutcome::Skipped);
        };
        match rev {
            ReplicaEvent::Tick { node } => {
                let id = node_of(node);
                pending_persist.insert(id, true);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::PersistDone { node, ok } => {
                let id = node_of(node);
                if pending_persist.remove(&id).unwrap_or(false) {
                    if *ok {
                        // Strict PR-2: VoteReq is emitted ONLY after persist_done.
                        cluster.net.send(id, 2, b"VoteReq:1".to_vec());
                    }
                    Ok(EventOutcome::Applied)
                } else {
                    Ok(EventOutcome::Skipped)
                }
            }
            ReplicaEvent::Deliver {
                from,
                kind,
                term,
                to,
            } => {
                let f = node_of(from);
                let t = node_of(to);
                let tag = format!("{kind}:{term}").into_bytes();
                if cluster
                    .net
                    .deliver_matching(|d| d.from == f && d.to == t && d.payload == tag)
                    .is_some()
                {
                    Ok(EventOutcome::Applied)
                } else {
                    Ok(EventOutcome::Skipped)
                }
            }
            ReplicaEvent::Drop {
                from,
                kind,
                term,
                to,
            } => {
                let f = node_of(from);
                let t = node_of(to);
                let tag = format!("{kind}:{term}").into_bytes();
                if cluster
                    .net
                    .drop_matching(|d| d.from == f && d.to == t && d.payload == tag)
                    .is_some()
                {
                    Ok(EventOutcome::Applied)
                } else {
                    Ok(EventOutcome::Skipped)
                }
            }
            ReplicaEvent::Partition { node } => {
                let id = node_of(node);
                let peers: Vec<u32> = cluster.node_ids().collect();
                cluster.net.isolate(id, &peers);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Heal { node } => {
                let id = node_of(node);
                let peers: Vec<u32> = cluster.node_ids().collect();
                cluster.net.heal_node(id, &peers);
                Ok(EventOutcome::Applied)
            }
            _ => Ok(EventOutcome::Skipped),
        }
    };

    let report: ReplayReport = schedule.replay(c, &mut driver)?;
    ensure(report.total == 7, &format!("total = {}", report.total))?;
    ensure(
        report.applied == 5,
        &format!("applied = {}", report.applied),
    )?;
    ensure(
        report.skipped == 2,
        &format!("skipped = {}", report.skipped),
    )?;
    ensure(
        report.skipped_indices == vec![1, 4],
        &format!("skipped_indices = {:?}", report.skipped_indices),
    )
}

// obligation: I-sim-16 kind=sim suite=cluster-sim
#[test]
fn a_schedule_replay_counts_skipped_events() {
    let suite = ClusterSuite::new("cluster-sim", replay_counts_skipped_body)
        .with_config(ClusterConfig::with_nodes(3));
    cluster::evidence(&suite, 0..16);
}

// obligation: I-sim-16
#[test]
fn all_committed_v2_schedules_parse_and_replay_deterministically() {
    let root = repo_root().join("models/schedules");
    let fixtures: &[(&str, ScheduleModel, &str)] = &[
        (
            "replica/FollowerAcksBeforePersist.json",
            ScheduleModel::Replica,
            "FollowerNeverAcksUnpersisted",
        ),
        (
            "replica/LeaderCountsOwnBeforePersist.json",
            ScheduleModel::Replica,
            "CommittedOnTwoDurable",
        ),
        (
            "replica/AckBeforeApply.json",
            ScheduleModel::Replica,
            "NoAckBeforeApply",
        ),
        (
            "replica/ReadIndexWithoutQuorum.json",
            ScheduleModel::Replica,
            "ReadResultCarriesCurrentTermProof",
        ),
        (
            "replica/TruncateCommitted.json",
            ScheduleModel::Replica,
            "TruncationNeverCommitted",
        ),
        (
            "snapshot/InstallInPlace.json",
            ScheduleModel::Snapshot,
            "InstallIsAllOrNothing",
        ),
        (
            "snapshot/AckBeforeInstall.json",
            ScheduleModel::Snapshot,
            "ReceiverAcksOnlyAfterDurableInstall",
        ),
        (
            "membership/PromoteBeforeCatchUp.json",
            ScheduleModel::Membership,
            "NoRemoveBeforeCaughtUp",
        ),
        (
            "membership/RemoveBeforePromote.json",
            ScheduleModel::Membership,
            "NoRemoveBeforeCaughtUp",
        ),
        (
            "membership/SkipJointForTwoChanges.json",
            ScheduleModel::Membership,
            "JointQuorumOverlap",
        ),
        (
            "composed/EvidenceFromAppliedState.json",
            ScheduleModel::Composed,
            "CancelVersusCommittedUnappliedResolvesOnce",
        ),
        (
            "composed/ReleaseWithoutFence.json",
            ScheduleModel::Composed,
            "NoCommitAfterRelease",
        ),
        (
            "composed/ReadyBeforeBarrier.json",
            ScheduleModel::Composed,
            "JoinerInheritsBarriers",
        ),
        (
            "erasure/SwitchIgnoresSuffix.json",
            ScheduleModel::Erasure,
            "SwitchOnlyWithProvenFreeSuffix",
        ),
        (
            "erasure/InstallStaleSnapshotNoWithdraw.json",
            ScheduleModel::Erasure,
            "InstallWithdrawsAck",
        ),
    ];

    for &(rel, expected_model, expected_violates) in fixtures {
        let text =
            std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let sched = Schedule::parse(&text).unwrap_or_else(|e| panic!("parse {rel}: {e}"));
        assert_eq!(sched.version, 2, "{rel}");
        assert_eq!(sched.model, expected_model, "{rel}");
        assert_eq!(
            sched.claim,
            ScheduleClaim::Violates(expected_violates.to_owned()),
            "{rel}"
        );
        assert!(!sched.events.is_empty(), "{rel} has events");

        // Replay twice from the same seed and assert byte-for-byte identical cluster traces.
        let run_once = || -> (ReplayReport, Vec<u8>) {
            let mut c = Cluster::<()>::new(Seed(77), ClusterConfig::with_nodes(4));
            let mut driver = |cluster: &mut Cluster<()>,
                              _idx: usize,
                              ev: &ScheduleEvent|
             -> Result<EventOutcome, String> {
                match ev {
                    ScheduleEvent::Replica(ReplicaEvent::Crash { .. })
                    | ScheduleEvent::Snapshot(SnapshotEvent::Crash { .. }) => {
                        cluster.crash_node(1, sp_sim::CrashPolicy::Subset);
                        Ok(EventOutcome::Applied)
                    }
                    ScheduleEvent::Replica(ReplicaEvent::Restart { .. })
                    | ScheduleEvent::Snapshot(SnapshotEvent::Restart { .. }) => {
                        if !cluster.node(1).is_running() {
                            cluster.restart_node(1);
                            Ok(EventOutcome::Applied)
                        } else {
                            Ok(EventOutcome::Skipped)
                        }
                    }
                    ScheduleEvent::Snapshot(SnapshotEvent::WipeDisk { .. })
                    | ScheduleEvent::Membership(MembershipEvent::WipeVoter { .. })
                    | ScheduleEvent::Erasure(ErasureEvent::ReplaceDisk { .. }) => {
                        cluster.wipe_disk(2);
                        Ok(EventOutcome::Applied)
                    }
                    ScheduleEvent::Composed(ComposedEvent::SlotDown { .. }) => {
                        cluster.net.isolate(3, &[1, 2, 3, 4]);
                        Ok(EventOutcome::Applied)
                    }
                    _ => Ok(EventOutcome::Applied),
                }
            };
            let report = sched
                .replay(&mut c, &mut driver)
                .unwrap_or_else(|e| panic!("replay {rel}: {e}"));
            (report, c.trace().bytes())
        };

        let (r1, t1) = run_once();
        let (r2, t2) = run_once();
        assert_eq!(r1, r2, "{rel}: identical replay report");
        assert_eq!(t1, t2, "{rel}: byte-for-byte identical trace");
        assert_eq!(r1.total, sched.events.len(), "{rel}");
        assert_eq!(r1.applied + r1.skipped, r1.total, "{rel}");
    }

    // Negative parser tests: version 1, unknown model, unknown event, missing field, extra field,
    // both violates & reaches, trailing garbage.
    let bad_inputs = [
        // version 1
        r#"{"version":1,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[]}"#,
        // unknown model
        r#"{"version":2,"name":"x","model":"models/other/Foo.tla","config":"x","violates":"Y","constants":{},"events":[]}"#,
        // unknown event
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"bogus"}]}"#,
        // missing field
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"tick"}]}"#,
        // extra field
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"tick","node":"v1","extra":1}]}"#,
        // both violates and reaches
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","reaches":"Z","constants":{},"events":[]}"#,
        // neither violates nor reaches
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","constants":{},"events":[]}"#,
        // trailing garbage
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[]} trailing"#,
        // invalid survive kept value
        r#"{"version":2,"name":"x","model":"models/replica/SnapshotInstall.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"crash","node":"follower","survive":[{"kept":"maybe","sector":{"file":"live_gen","n":0}}]}]}"#,
        // invalid replica deliver kind
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"deliver","from":"v1","kind":"BogusMsg","term":1,"to":"v2"}]}"#,
        // wrong survive sector.file for replica (snapshot file kind)
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"crash","node":"v1","survive":[{"kept":"synced","sector":{"file":"live_gen","n":0}}]}]}"#,
        // wrong survive sector.file for snapshot (replica file kind)
        r#"{"version":2,"name":"x","model":"models/replica/SnapshotInstall.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"crash","node":"follower","survive":[{"kept":"synced","sector":{"file":"wal","n":0}}]}]}"#,
        // invalid snapshot inject_stale kind
        r#"{"version":2,"name":"x","model":"models/replica/SnapshotInstall.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"inject_stale","kind":"bad_kind"}]}"#,
        // invalid membership handshake format
        r#"{"version":2,"name":"x","model":"models/replica/Membership.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"handshake","format":"v99","raft_id":1}]}"#,
        // invalid composed read_evidence source
        r#"{"version":2,"name":"x","model":"models/composed/TwoSlotControl.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"read_evidence","res":"r1","slot":"s0","source":"bogus"}]}"#,
        // invalid erasure mode (entity mode is Phase 5, not Phase 2)
        r#"{"version":2,"name":"x","model":"models/erasure/ErasureVoters.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"append_entry","idx":1,"kind":"deny_fence","mode":"entity"}]}"#,
        // empty identifier string
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[{"ev":"tick","node":""}]}"#,
        // empty events array
        r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{},"events":[]}"#,
        // mismatched name and config
        r#"{"version":2,"name":"a","model":"models/replica/ThreeVoter.tla","config":"b","violates":"Y","constants":{},"events":[{"ev":"tick","node":"v1"}]}"#,
    ];
    for (i, bad) in bad_inputs.iter().enumerate() {
        assert!(
            Schedule::parse(bad).is_err(),
            "bad input #{i} must be rejected: {bad}"
        );
    }

    // Valid Unicode escapes (including UTF-16 surrogate pair) and negative constant integer parse cleanly.
    let unicode_json = r#"{"version":2,"name":"x","model":"models/replica/ThreeVoter.tla","config":"x","violates":"Y","constants":{"Offset":-5,"Tag":"\u0041\uD83D\uDE00"},"events":[{"ev":"tick","node":"v1"}]}"#;
    let parsed =
        Schedule::parse(unicode_json).expect("valid unicode escapes and negative constant");
    assert_eq!(
        parsed.constants.get("Offset"),
        Some(&sp_sim::schedule::JsonValue::Int(-5))
    );
    assert_eq!(
        parsed.constants.get("Tag"),
        Some(&sp_sim::schedule::JsonValue::String(
            "A\u{1F600}".to_owned()
        ))
    );

    // Deeply nested JSON exceeds MAX_JSON_DEPTH cleanly without stack overflow.
    let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
    assert!(Schedule::parse(&deep).is_err());
}
