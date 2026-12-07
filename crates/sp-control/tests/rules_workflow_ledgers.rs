//! Comprehensive Phase 4 (Task 4.7) & Phase 5 (Task 5.2) per-record control ledger tests.
//!
//! Covers obligations:
//! * `O84-2`, `O85-2`: per-record issue, job, rule, and delivery ledgers (never whole-state blobs).
//! * `O108-1`: O(1) serialized commit bytes and O(1) decoded records per rule commit as state scales.
//! * `C07-6`, `D7.2-12`: fenced `(rule, version, at)` evaluation, atomic outbox intents, no partial alerts.
//! * `O37-1`: hard bounds (128 gaps, 1,024 cmds, 4,096 incident stubs, 8 MiB condition state,
//!   64 late cmds, retired incident never reopened).
//! * `P-ingest-2`: terminal job attempt immutability checked at proposal & apply.
//! * `C05-7`, `C08-2`, `D12-9`: atomic tx outbox, fenced claim/complete, `Unknown` delivery visibility,
//!   90-day lifecycle evidence journal, explicit durable gap before expiry, admission backpressure.
//! * `C07-2`, `P-artifacts-4`: verified-fragment artifact ref commit, cancel fence without quota refund.
//! * `P-replay-4`: append-only digest-sealed `<= 1024` replay checkpoints, project retirement forgets at once.
//! * `O110-20`: PR-12 multi-voter entity-mode deletion tracking for replay/profile/artifact roots.

use std::path::Path;

use sha2::{Digest, Sha256};
use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::effects::ControlEffect;
use sp_control::erase::{ControlErasureMode, LegalHoldRecord, VoterDiskId};
use sp_control::reserve::QuotaTarget;
use sp_control::retry::RetryConfig;
use sp_control::rules_ledger::{
    ConditionState, ConditionStatus, MAX_CONDITION_STATE_PAYLOAD_BYTES,
    MAX_PROJECT_CONDITION_STATE_BYTES, MAX_RULE_DEF_ENCODED_BYTES, RuleIntentKind, RuleKind,
    RuleOutboxIntent, RulesLedger,
};
use sp_control::snapshot::{
    CONTROL_SNAPSHOT_CHUNK_TARGET, ControlSnapshot, ControlSnapshotChunk, ControlSnapshotManifest,
    SnapshotError, build_control_snapshot, verify_and_restore_snapshot,
};
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_control::table::{LedgerTable, TableKind, WriteDelta};
use sp_control::workflow_ledger::{
    ArtifactRefState, EntityVoterAck, IncidentStatus, IssueActionKind, IssueStatus,
    JobAttemptState, JobOverlapPolicy, JobRunState, LIFECYCLE_EVIDENCE_RETENTION_NS,
    LifecycleEvidenceKind, MAX_ARTIFACT_FRAGMENT_BYTES, MAX_INCIDENT_LATE_CMDS,
    MAX_INCIDENT_STUBS_PER_PROJECT, MAX_ISSUE_CMDS_PER_GROUP, MAX_ISSUE_GAPS_PER_GROUP,
    MAX_REPLAY_CHECKPOINTS, NotificationChannelKind, OutboxDeliveryOutcome, OutboxIntentKind,
    OutboxIntentSpec, WorkflowLedger,
};
use sp_model::{Cause, Id, InvalidReason, Outcome, Refusal};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::entry::EntityKind;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    )
}

fn apply_cmd(
    state: &mut ControlState,
    seq: &mut u64,
    at_ns: i64,
    cmd: Command,
) -> (
    Outcome<sp_control::command::CommandResult>,
    WriteDelta,
    Vec<ControlEffect>,
    usize,
) {
    *seq += 1;
    let entry = ControlEntry {
        admission_seq: *seq,
        admitted_at_ns: at_ns,
        term: 1,
        index: *seq,
        command: cmd,
    };
    let wire = entry.encode().expect("entry encode");
    let decoded = ControlEntry::decode(&wire).expect("entry decode");
    assert_eq!(decoded, entry, "wire round-trip mismatch");
    let (out, delta, effects) = apply_entry(state, &decoded);
    (out, delta, effects, wire.len())
}

fn decode_delta_records(delta: &WriteDelta) -> (u64, u64) {
    let mut rules = RulesLedger::default();
    let mut workflow = WorkflowLedger::default();
    for m in &delta.mutations {
        if let Some(val) = &m.value {
            match m.table {
                TableKind::Rules => rules.load_row(&m.key, val).expect("rules load_row"),
                TableKind::Workflow => workflow.load_row(&m.key, val).expect("workflow load_row"),
                _ => {}
            }
        }
    }
    (rules.records_decoded(), workflow.records_decoded())
}

fn make_rule_upsert(org: Id, project: Id, rule_id: Id, cmd_id: Id, name: &str) -> Command {
    Command {
        id: cmd_id,
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::UpsertRule {
            org,
            project,
            rule_id,
            kind: RuleKind::Alert,
            name: name.to_owned(),
            profile: "promql-prometheus-3.13.5".to_owned(),
            expr: "rate(http_requests_total[5m]) > 0.05".to_owned(),
            interval_ns: 60_000_000_000,
            for_duration_ns: 300_000_000_000,
            keep_firing_for_ns: 60_000_000_000,
            allow_partial: false,
            enabled: true,
            labels: vec![("severity".to_owned(), "critical".to_owned())],
            annotations: vec![("summary".to_owned(), "high error rate".to_owned())],
        },
    }
}

fn seed_scale_state(
    state: &mut ControlState,
    seq: &mut u64,
    org: Id,
    project: Id,
    count: u64,
) -> (Id, Id, Id, Id) {
    let mut first_rule = id(0x20, 1);
    let mut first_issue = id(0x21, 1);
    let mut first_job = id(0x22, 1);
    let mut first_run = id(0x23, 1);
    for i in 1..=count {
        let r_id = id(0x20, i);
        let ig_id = id(0x21, i);
        let j_id = id(0x22, i);
        let jr_id = id(0x23, i);
        if i == 1 {
            first_rule = r_id;
            first_issue = ig_id;
            first_job = j_id;
            first_run = jr_id;
        }
        let (out, _, _, _) = apply_cmd(
            state,
            seq,
            10_000 + i as i64,
            make_rule_upsert(org, project, r_id, id(0x30, i), &format!("rule-{i}")),
        );
        assert!(matches!(out, Outcome::Applied(_)));

        let (out, _, _, _) = apply_cmd(
            state,
            seq,
            10_000 + i as i64,
            Command {
                id: id(0x31, i),
                issued_at_ns: 10_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::UpsertIssueGroup {
                    org,
                    project,
                    group_id: ig_id,
                    fingerprint: [i as u8; 32],
                    grouping_version: 1,
                    status: IssueStatus::Open,
                    owner: None,
                    title: format!("issue-{i}"),
                    seen_at_ns: 10_000 + i as i64,
                    add_occurrences: 1,
                    resolved_in_release: None,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));

        let (out, _, _, _) = apply_cmd(
            state,
            seq,
            10_000 + i as i64,
            Command {
                id: id(0x32, i),
                issued_at_ns: 10_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::UpsertJobDef {
                    org,
                    project,
                    job_id: j_id,
                    name: format!("job-{i}"),
                    timezone: "UTC".to_owned(),
                    schedule_expr: "*/5 * * * *".to_owned(),
                    grace_ns: 60_000_000_000,
                    timeout_ns: 300_000_000_000,
                    overlap_policy: JobOverlapPolicy::Forbid,
                    enabled: true,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));

        let (out, _, _, _) = apply_cmd(
            state,
            seq,
            10_000 + i as i64,
            Command {
                id: id(0x33, i),
                issued_at_ns: 10_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::UpsertJobRun {
                    org,
                    project,
                    job_id: j_id,
                    run_id: jr_id,
                    scheduled_at_ns: 10_000 + i as i64,
                    schedule_zone: "UTC".to_owned(),
                    schedule_fold: 0,
                    state: JobRunState::Running,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    (first_rule, first_issue, first_job, first_run)
}

fn measure_domain_rule_commit_cost(prior_entities: u64, samples: u64) -> f64 {
    let ctl = id(0xC0, 90);
    let org = id(0x01, 90);
    let project = id(0x02, 90);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 90), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 2_048,
            max_tail_bytes: 8 * 1024 * 1024,
        },
        segment_bytes: 16 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(9001), Path::new("ctl"), cfg).expect("create");
    let mut cmds = Vec::new();
    for i in 1..=prior_entities {
        cmds.push(make_rule_upsert(
            org,
            project,
            id(0x20, i),
            id(0x40, i),
            &format!("rule-{i}"),
        ));
        cmds.push(Command {
            id: id(0x41, i),
            issued_at_ns: 2_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIssueGroup {
                org,
                project,
                group_id: id(0x21, i),
                fingerprint: [i as u8; 32],
                grouping_version: 1,
                status: IssueStatus::Open,
                owner: None,
                title: format!("issue-{i}"),
                seen_at_ns: 2_000 + i as i64,
                add_occurrences: 1,
                resolved_in_release: None,
            },
        });
        cmds.push(Command {
            id: id(0x42, i),
            issued_at_ns: 2_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobDef {
                org,
                project,
                job_id: id(0x22, i),
                name: format!("job-{i}"),
                timezone: "UTC".to_owned(),
                schedule_expr: "*/5 * * * *".to_owned(),
                grace_ns: 60_000_000_000,
                timeout_ns: 300_000_000_000,
                overlap_policy: JobOverlapPolicy::Forbid,
                enabled: true,
            },
        });
    }
    for chunk in cmds.chunks(256) {
        let outs = dom
            .commit_batch(chunk.to_vec(), 50_000, 1)
            .expect("seed batch");
        assert!(outs.iter().all(|o| matches!(o, Outcome::Applied(_))));
    }
    let _ = dom.cut_now().expect("clean cut after seed");

    let target_rule = id(0x20, 1);
    let _pin = dom.pin_reader().expect("pin reader");
    let before = dom.bytes_submitted();
    for s in 1..=samples {
        let cmd = Command {
            id: id(0x55, s),
            issued_at_ns: 100_000 + s as i64 * 60_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project,
                rule_id: target_rule,
                rule_version: 1,
                eval_at_ns: 100_000 + s as i64 * 60_000,
                leader_epoch: 1,
                payload_digest: [s as u8; 32],
                status: ConditionStatus::Firing,
                since_ns: 100_000,
                active_series_count: 3,
                condition_payload: vec![0xAB; 64],
                outbox_intents: vec![RuleOutboxIntent {
                    intent_id: id(0x56, s),
                    delivery_id: id(0x57, s),
                    kind: RuleIntentKind::ConditionTransition,
                    target_id: target_rule,
                    payload_digest: [s as u8; 32],
                    payload: vec![0xCD; 32],
                }],
            },
        };
        let (out, _) = dom
            .commit_command(cmd, 100_000 + s as i64 * 60_000, 1)
            .expect("commit rule eval");
        assert!(matches!(out, Outcome::Applied(_)));
    }
    let total = dom.bytes_submitted() - before;
    total as f64 / samples as f64
}

// obligation: O85-2, O84-2
// pending Task 4.7: O108-1
#[test]
fn rule_issue_job_commits_are_o1_encoded_bytes_and_o1_decoded_records_from_10_to_1000() {
    let ctl = id(0xC0, 1);
    let org = id(0x01, 1);
    let project = id(0x02, 1);

    let mut small = ControlState::new(ctl, RetryConfig::default());
    let mut seq_s = 0u64;
    let (r_s, ig_s, j_s, jr_s) = seed_scale_state(&mut small, &mut seq_s, org, project, 10);

    let mut large = ControlState::new(ctl, RetryConfig::default());
    let mut seq_l = 0u64;
    let (r_l, ig_l, j_l, jr_l) = seed_scale_state(&mut large, &mut seq_l, org, project, 1_000);

    assert_eq!(small.rules().rules().len(), 10);
    assert_eq!(large.rules().rules().len(), 1_000);
    assert_eq!(large.workflow().issue_groups().len(), 1_000);
    assert_eq!(large.workflow().job_defs().len(), 1_000);

    let make_eval = |rule_id: Id| Command {
        id: id(0x90, 1),
        issued_at_ns: 900_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::CommitRuleEval {
            org,
            project,
            rule_id,
            rule_version: 1,
            eval_at_ns: 900_000,
            leader_epoch: 1,
            payload_digest: [0x11; 32],
            status: ConditionStatus::Firing,
            since_ns: 900_000,
            active_series_count: 5,
            condition_payload: vec![0x5A; 96],
            outbox_intents: vec![
                RuleOutboxIntent {
                    intent_id: id(0x91, 1),
                    delivery_id: id(0x92, 1),
                    kind: RuleIntentKind::RecordingEmit,
                    target_id: rule_id,
                    payload_digest: [0x22; 32],
                    payload: vec![0x33; 48],
                },
                RuleOutboxIntent {
                    intent_id: id(0x91, 2),
                    delivery_id: id(0x92, 2),
                    kind: RuleIntentKind::ConditionTransition,
                    target_id: rule_id,
                    payload_digest: [0x44; 32],
                    payload: vec![0x55; 48],
                },
            ],
        },
    };

    let (out_s, delta_s, eff_s, wire_s) =
        apply_cmd(&mut small, &mut seq_s, 900_000, make_eval(r_s));
    let (out_l, delta_l, eff_l, wire_l) =
        apply_cmd(&mut large, &mut seq_l, 900_000, make_eval(r_l));
    assert!(matches!(out_s, Outcome::Applied(_)));
    assert!(matches!(out_l, Outcome::Applied(_)));
    assert_eq!(eff_s.len(), 2);
    assert_eq!(eff_l.len(), 2);

    // Exact O(1) serialized wire size, exact O(1) WriteDelta bytes & keys, exact O(1) decoded rows!
    assert_eq!(wire_s, wire_l, "encoded ControlEntry bytes must be O(1)");
    assert_eq!(
        delta_s.bytes_written(),
        delta_l.bytes_written(),
        "WriteDelta encoded bytes must be O(1)"
    );
    assert_eq!(
        delta_s.touched_keys(),
        delta_l.touched_keys(),
        "WriteDelta touched keys must be O(1)"
    );
    assert_eq!(small.rules().touched_keys(), 2);
    assert_eq!(large.rules().touched_keys(), 2);
    assert_eq!(small.workflow().touched_keys(), 2);
    assert_eq!(large.workflow().touched_keys(), 2);

    let (dec_r_s, dec_w_s) = decode_delta_records(&delta_s);
    let (dec_r_l, dec_w_l) = decode_delta_records(&delta_l);
    assert_eq!((dec_r_s, dec_w_s), (2, 2));
    assert_eq!((dec_r_l, dec_w_l), (2, 2));

    // O(1) issue command & job attempt commit at N=10 vs N=1,000 (`O84-2`, `O85-2`).
    let make_issue_cmd = |gid: Id| Command {
        id: id(0x93, 1),
        issued_at_ns: 901_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::ApplyIssueCmd {
            org,
            project,
            group_id: gid,
            cmd_id: id(0x94, 1),
            actor: id(0x95, 1),
            action: IssueActionKind::Resolve,
            new_owner: None,
            resolved_in_release: None,
            payload_digest: [0x77; 32],
        },
    };
    let (_, idelta_s, _, iwire_s) =
        apply_cmd(&mut small, &mut seq_s, 901_000, make_issue_cmd(ig_s));
    let (_, idelta_l, _, iwire_l) =
        apply_cmd(&mut large, &mut seq_l, 901_000, make_issue_cmd(ig_l));
    assert_eq!(iwire_s, iwire_l);
    assert_eq!(idelta_s.bytes_written(), idelta_l.bytes_written());
    assert_eq!(decode_delta_records(&idelta_s), (0, 2));
    assert_eq!(decode_delta_records(&idelta_l), (0, 2));

    let make_attempt = |jid: Id, rid: Id| Command {
        id: id(0x96, 1),
        issued_at_ns: 902_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::RecordJobAttempt {
            org,
            project,
            job_id: jid,
            run_id: rid,
            attempt_id: id(0x97, 1),
            attempt_no: 1,
            state: JobAttemptState::Succeeded,
            started_at_ns: 900_000,
            finished_at_ns: 902_000,
            exit_code: 0,
            summary_digest: [0x88; 32],
        },
    };
    let (_, jdelta_s, _, jwire_s) =
        apply_cmd(&mut small, &mut seq_s, 902_000, make_attempt(j_s, jr_s));
    let (_, jdelta_l, _, jwire_l) =
        apply_cmd(&mut large, &mut seq_l, 902_000, make_attempt(j_l, jr_l));
    assert_eq!(jwire_s, jwire_l);
    assert_eq!(jdelta_s.bytes_written(), jdelta_l.bytes_written());
    assert_eq!(decode_delta_records(&jdelta_s), (0, 2));
    assert_eq!(decode_delta_records(&jdelta_l), (0, 2));

    // Real ControlDomain disk submission bytes per CommitRuleEval across 10 -> 1,000 -> 5,000 (`O108-1`).
    let disk_avg_10 = measure_domain_rule_commit_cost(10, 32);
    let disk_avg_1000 = measure_domain_rule_commit_cost(1_000, 32);
    let disk_avg_5000 = measure_domain_rule_commit_cost(5_000, 32);
    let ratio_10_1000 = disk_avg_1000 / disk_avg_10;
    let ratio_1000_5000 = disk_avg_5000 / disk_avg_1000;
    println!(
        "O108-1 CommitRuleEval: wire={} B (N=10 & N=1000), delta={} B (N=10 & N=1000), decoded=4 records; \
         ControlDomain disk bytes/commit N=10 -> {:.0} B, N=1,000 -> {:.0} B (ratio {:.3}), \
         N=5,000 -> {:.0} B (1000->5000 ratio {:.3})",
        wire_s,
        delta_s.bytes_written(),
        disk_avg_10,
        disk_avg_1000,
        ratio_10_1000,
        disk_avg_5000,
        ratio_1000_5000
    );
    assert!(
        ratio_10_1000 <= 1.5,
        "ControlDomain CommitRuleEval disk cost scaled abnormally from 10 to 1,000: {disk_avg_10:.0} B vs {disk_avg_1000:.0} B (ratio {ratio_10_1000:.3})"
    );
    assert!(
        (1.0 / 1.25..=1.25).contains(&ratio_1000_5000),
        "ControlDomain CommitRuleEval disk cost grew from 1,000 to 5,000: {disk_avg_1000:.0} B vs {disk_avg_5000:.0} B (ratio {ratio_1000_5000:.3})"
    );
}

// pending Task 4.7: C07-6
#[test]
fn rule_eval_fence_first_payload_wins_and_alert_forbids_allow_partial() {
    let ctl = id(0xC0, 2);
    let org = id(0x01, 2);
    let project = id(0x02, 2);
    let rule_id = id(0x20, 2);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Alert with allow_partial = true MUST be rejected (`D7.2-12`).
    let bad_alert = Command {
        id: id(0x70, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::UpsertRule {
            org,
            project,
            rule_id,
            kind: RuleKind::Alert,
            name: "bad-alert".to_owned(),
            profile: "promql-prometheus-3.13.5".to_owned(),
            expr: "up == 0".to_owned(),
            interval_ns: 30_000_000_000,
            for_duration_ns: 0,
            keep_firing_for_ns: 0,
            allow_partial: true,
            enabled: true,
            labels: Vec::new(),
            annotations: Vec::new(),
        },
    };
    assert!(bad_alert.validate_shape().is_err());
    assert!(bad_alert.encode().is_err());
    seq += 1;
    let (out, _, _) = apply_entry(
        &mut state,
        &ControlEntry {
            admission_seq: seq,
            admitted_at_ns: 1_000,
            term: 1,
            index: seq,
            command: bad_alert,
        },
    );
    assert_eq!(
        out,
        Outcome::applied_rejected(Cause::Invalid(InvalidReason::Batch))
    );

    // Valid alert rule upsert -> rule_version = 1.
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_000,
        make_rule_upsert(org, project, rule_id, id(0x70, 2), "alert-ok"),
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state
            .rules()
            .rule(org, project, rule_id)
            .unwrap()
            .rule_version,
        1
    );

    // First CommitRuleEval at (rule, v1, t=60_000) commits fence + condition + 1 outbox intent.
    let eval1 = Command {
        id: id(0x70, 3),
        issued_at_ns: 60_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::CommitRuleEval {
            org,
            project,
            rule_id,
            rule_version: 1,
            eval_at_ns: 60_000,
            leader_epoch: 1,
            payload_digest: [0xAA; 32],
            status: ConditionStatus::Pending,
            since_ns: 60_000,
            active_series_count: 1,
            condition_payload: b"state-v1".to_vec(),
            outbox_intents: vec![RuleOutboxIntent {
                intent_id: id(0x71, 1),
                delivery_id: id(0x72, 1),
                kind: RuleIntentKind::ConditionTransition,
                target_id: rule_id,
                payload_digest: [0xAA; 32],
                payload: b"intent-1".to_vec(),
            }],
        },
    };
    let (out, _, eff, _) = apply_cmd(&mut state, &mut seq, 60_000, eval1);
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(eff.len(), 1);
    assert_eq!(state.workflow().outbox_intents().len(), 1);

    // Duplicate retry with DIFFERENT command ID but IDENTICAL payload_digest at (rule, v1, t=60_000):
    // idempotent no-op, emits ZERO additional outbox intents!
    let eval_dup = Command {
        id: id(0x70, 4),
        issued_at_ns: 60_500,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::CommitRuleEval {
            org,
            project,
            rule_id,
            rule_version: 1,
            eval_at_ns: 60_000,
            leader_epoch: 2,
            payload_digest: [0xAA; 32],
            status: ConditionStatus::Pending,
            since_ns: 60_000,
            active_series_count: 1,
            condition_payload: b"state-v1".to_vec(),
            outbox_intents: vec![RuleOutboxIntent {
                intent_id: id(0x71, 2),
                delivery_id: id(0x72, 2),
                kind: RuleIntentKind::ConditionTransition,
                target_id: rule_id,
                payload_digest: [0xAA; 32],
                payload: b"intent-dup".to_vec(),
            }],
        },
    };
    let (out, _, eff, _) = apply_cmd(&mut state, &mut seq, 60_500, eval_dup);
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(eff.is_empty(), "duplicate fenced eval must emit 0 effects");
    assert_eq!(state.workflow().outbox_intents().len(), 1);

    // Conflicting leader at same (rule, v1, t=60_000) with DIFFERENT payload_digest -> Conflict!
    let eval_conflict = Command {
        id: id(0x70, 5),
        issued_at_ns: 61_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::CommitRuleEval {
            org,
            project,
            rule_id,
            rule_version: 1,
            eval_at_ns: 60_000,
            leader_epoch: 2,
            payload_digest: [0xBB; 32],
            status: ConditionStatus::Firing,
            since_ns: 60_000,
            active_series_count: 2,
            condition_payload: b"state-conflict".to_vec(),
            outbox_intents: vec![RuleOutboxIntent {
                intent_id: id(0x71, 3),
                delivery_id: id(0x72, 3),
                kind: RuleIntentKind::ConditionTransition,
                target_id: rule_id,
                payload_digest: [0xBB; 32],
                payload: b"intent-conflict".to_vec(),
            }],
        },
    };
    let (out, _, eff, _) = apply_cmd(&mut state, &mut seq, 61_000, eval_conflict);
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
    assert!(eff.is_empty());
    assert_eq!(state.workflow().outbox_intents().len(), 1);
    assert_eq!(
        state
            .rules()
            .condition(org, project, rule_id)
            .unwrap()
            .payload,
        b"state-v1"
    );

    // Saved view upsert + precondition + delete.
    let view_id = id(0x25, 1);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        62_000,
        Command {
            id: id(0x70, 6),
            issued_at_ns: 62_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::SavedView {
                    org,
                    project,
                    view_id,
                },
                0,
            ),
            body: Body::UpsertSavedView {
                org,
                project,
                view_id,
                name: "Latency p99".to_owned(),
                profile: "promql-prometheus-3.13.5".to_owned(),
                query_expr: "histogram_quantile(0.99, rate(http_dur_bucket[5m]))".to_owned(),
                owner: id(0x09, 1),
                shared: true,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(state.rules().saved_view_version(org, project, view_id), 1);

    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        63_000,
        Command {
            id: id(0x70, 7),
            issued_at_ns: 63_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::SavedView {
                    org,
                    project,
                    view_id,
                },
                1,
            ),
            body: Body::DeleteSavedView {
                org,
                project,
                view_id,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(state.rules().saved_view(org, project, view_id).is_none());
}

// obligation: O37-1
#[test]
fn hard_bounds_enforced_for_issue_gaps_cmds_incidents_late_cmds_condition_state_and_retired() {
    let ctl = id(0xC0, 3);
    let org = id(0x01, 3);
    let project = id(0x02, 3);
    let group_id = id(0x21, 3);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1. Issue gaps hard bound <= 128 per group.
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x80, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIssueGroup {
                org,
                project,
                group_id,
                fingerprint: [0x11; 32],
                grouping_version: 1,
                status: IssueStatus::Open,
                owner: None,
                title: "panic".to_owned(),
                seen_at_ns: 1_000,
                add_occurrences: 1,
                resolved_in_release: None,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    for g in 1..=(MAX_ISSUE_GAPS_PER_GROUP as u64) {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            2_000 + g as i64,
            Command {
                id: id(0x81, g),
                issued_at_ns: 2_000 + g as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::RecordIssueGap {
                    org,
                    project,
                    group_id,
                    gap_seq: g,
                    start_ns: 1_000 + g as i64,
                    end_ns: 2_000 + g as i64,
                    reason: "retention gap".to_owned(),
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    // 129th gap rejected!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        9_000,
        Command {
            id: id(0x81, 999),
            issued_at_ns: 9_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordIssueGap {
                org,
                project,
                group_id,
                gap_seq: (MAX_ISSUE_GAPS_PER_GROUP + 1) as u64,
                start_ns: 9_000,
                end_ns: 10_000,
                reason: "overflow".to_owned(),
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::QuotaExceeded));

    // 2. Issue cmds hard bound <= 1,024 per group.
    for c in 1..=(MAX_ISSUE_CMDS_PER_GROUP as u64) {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            20_000 + c as i64,
            Command {
                id: id(0x82, c),
                issued_at_ns: 20_000 + c as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ApplyIssueCmd {
                    org,
                    project,
                    group_id,
                    cmd_id: id(0x83, c),
                    actor: id(0x09, 1),
                    action: IssueActionKind::Reopen,
                    new_owner: None,
                    resolved_in_release: None,
                    payload_digest: [c as u8; 32],
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    // Idempotent replay of existing issue cmd_id still succeeds at cap!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        30_000,
        Command {
            id: id(0x82, 99_001),
            issued_at_ns: 30_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ApplyIssueCmd {
                org,
                project,
                group_id,
                cmd_id: id(0x83, 1),
                actor: id(0x09, 1),
                action: IssueActionKind::Reopen,
                new_owner: None,
                resolved_in_release: None,
                payload_digest: [1u8; 32],
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    // 1,025th distinct issue cmd rejected!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        30_001,
        Command {
            id: id(0x82, 99_002),
            issued_at_ns: 30_001,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ApplyIssueCmd {
                org,
                project,
                group_id,
                cmd_id: id(0x83, 99_002),
                actor: id(0x09, 1),
                action: IssueActionKind::Resolve,
                new_owner: None,
                resolved_in_release: None,
                payload_digest: [0xFF; 32],
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::QuotaExceeded));

    // 3. Incident stubs hard bound <= 4,096 per project + retired never reopened + <= 64 late cmds.
    for i in 1..=(MAX_INCIDENT_STUBS_PER_PROJECT as u64) {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            40_000 + i as i64,
            Command {
                id: id(0x84, i),
                issued_at_ns: 40_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::UpsertIncident {
                    org,
                    project,
                    incident_id: id(0x85, i),
                    severity: 2,
                    title: format!("inc-{i}"),
                    source_rule_id: None,
                    condition_fresh: true,
                    outbox_intent: None,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    assert_eq!(
        state.workflow().project_incident_count(org, project),
        MAX_INCIDENT_STUBS_PER_PROJECT
    );
    // 4,097th new incident rejected!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        50_000,
        Command {
            id: id(0x84, 99_001),
            issued_at_ns: 50_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIncident {
                org,
                project,
                incident_id: id(0x85, 99_001),
                severity: 2,
                title: "overflow-inc".to_owned(),
                source_rule_id: None,
                condition_fresh: true,
                outbox_intent: None,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::QuotaExceeded));

    // 64 counted late commands on incident #1 succeed; 65th fails!
    let inc1 = id(0x85, 1);
    for l in 1..=(MAX_INCIDENT_LATE_CMDS as u64) {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            51_000 + l as i64,
            Command {
                id: id(0x86, l),
                issued_at_ns: 51_000 + l as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::RecordIncidentLateCmd {
                    org,
                    project,
                    incident_id: inc1,
                    cmd_id: id(0x87, l),
                    actor: id(0x09, 1),
                    stale_version: 1,
                    reason: "stale version".to_owned(),
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        52_000,
        Command {
            id: id(0x86, 999),
            issued_at_ns: 52_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordIncidentLateCmd {
                org,
                project,
                incident_id: inc1,
                cmd_id: id(0x87, 999),
                actor: id(0x09, 1),
                stale_version: 1,
                reason: "overflow".to_owned(),
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::QuotaExceeded));

    // Retire incident #1 -> can NEVER be reopened by TransitionIncident or UpsertIncident!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        53_000,
        Command {
            id: id(0x88, 1),
            issued_at_ns: 53_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::TransitionIncident {
                org,
                project,
                incident_id: inc1,
                new_status: IncidentStatus::Retired,
                condition_fresh: false,
                severity: 2,
                bump_impact: false,
                bump_ack: false,
                snooze_until_ns: 0,
                maintenance_until_ns: 0,
                outbox_intent: None,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    for (idx, target_status) in [
        IncidentStatus::Open,
        IncidentStatus::Acknowledged,
        IncidentStatus::Resolved,
        IncidentStatus::Retired,
    ]
    .into_iter()
    .enumerate()
    {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            54_000 + idx as i64,
            Command {
                id: id(0x88, 10 + idx as u64),
                issued_at_ns: 54_000 + idx as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::TransitionIncident {
                    org,
                    project,
                    incident_id: inc1,
                    new_status: target_status,
                    condition_fresh: true,
                    severity: 4,
                    bump_impact: true,
                    bump_ack: false,
                    snooze_until_ns: 0,
                    maintenance_until_ns: 0,
                    outbox_intent: None,
                },
            },
        );
        assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
    }
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        55_000,
        Command {
            id: id(0x88, 99),
            issued_at_ns: 55_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIncident {
                org,
                project,
                incident_id: inc1,
                severity: 4,
                title: "reopen attempt".to_owned(),
                source_rule_id: None,
                condition_fresh: true,
                outbox_intent: None,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
    assert_eq!(
        state
            .workflow()
            .incident(org, project, inc1)
            .unwrap()
            .status,
        IncidentStatus::Retired
    );

    // 4. Project condition state hard bound <= 8 MiB (`O37-1`).
    let proj_cond = id(0x02, 33);
    let chunk_payload_len = MAX_CONDITION_STATE_PAYLOAD_BYTES; // 12 KiB
    let sample_cond = ConditionState {
        org,
        project: proj_cond,
        rule_id: id(0x99, 1),
        rule_version: 1,
        leader_epoch: 1,
        status: ConditionStatus::Firing,
        since_ns: 1,
        last_eval_at_ns: 1,
        active_series_count: 1,
        payload: vec![0u8; chunk_payload_len],
        version: 1,
    };
    let per_rule_accounted = sample_cond.accounted_bytes();
    assert_eq!(per_rule_accounted, sample_cond.encode().len());
    let full_rules = (MAX_PROJECT_CONDITION_STATE_BYTES / per_rule_accounted) as u64;
    for r in 1..=full_rules {
        let rid = id(0x99, r);
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            60_000 + r as i64,
            make_rule_upsert(org, proj_cond, rid, id(0x9A, r), &format!("cap-{r}")),
        );
        assert!(matches!(out, Outcome::Applied(_)));
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            60_000 + r as i64,
            Command {
                id: id(0x9B, r),
                issued_at_ns: 60_000 + r as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::CommitRuleEval {
                    org,
                    project: proj_cond,
                    rule_id: rid,
                    rule_version: 1,
                    eval_at_ns: 60_000 + r as i64,
                    leader_epoch: 1,
                    payload_digest: [0x11; 32],
                    status: ConditionStatus::Firing,
                    since_ns: 60_000,
                    active_series_count: 1,
                    condition_payload: vec![0x7E; chunk_payload_len],
                    outbox_intents: Vec::new(),
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    let used = state.rules().project_condition_state_bytes(org, proj_cond);
    let remaining = MAX_PROJECT_CONDITION_STATE_BYTES - used;
    assert!(remaining < per_rule_accounted);

    // One more rule that exceeds 8 MiB by 1 byte MUST fail `Cause::QuotaExceeded`!
    let overflow_rule = id(0x99, full_rules + 1);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        70_000,
        make_rule_upsert(org, proj_cond, overflow_rule, id(0x9A, 9999), "overflow"),
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let exact_fit_payload = remaining.saturating_sub(ConditionState::FIXED_OVERHEAD_BYTES);
    let over_by_one_payload = exact_fit_payload + 1;
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        70_001,
        Command {
            id: id(0x9B, 9998),
            issued_at_ns: 70_001,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project: proj_cond,
                rule_id: overflow_rule,
                rule_version: 1,
                eval_at_ns: 70_001,
                leader_epoch: 1,
                payload_digest: [0x22; 32],
                status: ConditionStatus::Firing,
                since_ns: 70_001,
                active_series_count: 1,
                condition_payload: vec![0x01; over_by_one_payload],
                outbox_intents: Vec::new(),
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::QuotaExceeded));

    // Deleting rule #1 frees space so the new rule's condition state now fits!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        70_002,
        Command {
            id: id(0x9C, 1),
            issued_at_ns: 70_002,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::DeleteRule {
                org,
                project: proj_cond,
                rule_id: id(0x99, 1),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state.rules().project_condition_state_bytes(org, proj_cond),
        used - per_rule_accounted
    );
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        70_003,
        Command {
            id: id(0x9B, 9999),
            issued_at_ns: 70_003,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project: proj_cond,
                rule_id: overflow_rule,
                rule_version: 1,
                eval_at_ns: 70_003,
                leader_epoch: 1,
                payload_digest: [0x33; 32],
                status: ConditionStatus::Firing,
                since_ns: 70_003,
                active_series_count: 1,
                condition_payload: vec![0x01; over_by_one_payload],
                outbox_intents: Vec::new(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
}

// obligation: P-ingest-2
#[test]
fn terminal_job_attempts_are_immutable_at_proposal_and_apply_for_all_terminal_states() {
    let ctl = id(0xC0, 4);
    let org = id(0x01, 4);
    let project = id(0x02, 4);
    let job_id = id(0x22, 4);
    let run_id = id(0x23, 4);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x40, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobDef {
                org,
                project,
                job_id,
                name: "nightly-billing".to_owned(),
                timezone: "UTC".to_owned(),
                schedule_expr: "0 0 * * *".to_owned(),
                grace_ns: 60_000_000_000,
                timeout_ns: 600_000_000_000,
                overlap_policy: JobOverlapPolicy::Forbid,
                enabled: true,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_000,
        Command {
            id: id(0x40, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobRun {
                org,
                project,
                job_id,
                run_id,
                scheduled_at_ns: 2_000,
                schedule_zone: "UTC".to_owned(),
                schedule_fold: 0,
                state: JobRunState::Running,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    for (idx, terminal_state) in [
        JobAttemptState::Succeeded,
        JobAttemptState::Failed,
        JobAttemptState::Cancelled,
        JobAttemptState::TimedOut,
    ]
    .into_iter()
    .enumerate()
    {
        let attempt_id = id(0x24, (idx + 1) as u64);
        assert!(
            state
                .check_job_attempt_proposal(org, project, job_id, run_id, attempt_id)
                .is_ok()
        );

        // Pending -> Running -> Terminal all allowed.
        for (step, st) in [
            JobAttemptState::Pending,
            JobAttemptState::Running,
            terminal_state,
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                state
                    .check_job_attempt_proposal(org, project, job_id, run_id, attempt_id)
                    .is_ok()
            );
            let (out, _, _, _) = apply_cmd(
                &mut state,
                &mut seq,
                3_000 + (idx * 10 + step) as i64,
                Command {
                    id: id(0x41, (idx * 10 + step + 1) as u64),
                    issued_at_ns: 3_000 + (idx * 10 + step) as i64,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::RecordJobAttempt {
                        org,
                        project,
                        job_id,
                        run_id,
                        attempt_id,
                        attempt_no: (idx + 1) as u32,
                        state: st,
                        started_at_ns: 3_000,
                        finished_at_ns: if st.is_terminal() { 3_500 } else { 0 },
                        exit_code: if st == JobAttemptState::Succeeded {
                            0
                        } else {
                            1
                        },
                        summary_digest: [0x10 + idx as u8; 32],
                    },
                },
            );
            assert!(matches!(out, Outcome::Applied(_)));
        }

        let snapshot_before = *state
            .workflow()
            .job_attempt(org, project, job_id, run_id, attempt_id)
            .unwrap();
        assert_eq!(snapshot_before.state, terminal_state);

        // Proposal check MUST reject rewriting terminal attempt (`P-ingest-2`).
        assert_eq!(
            state.check_job_attempt_proposal(org, project, job_id, run_id, attempt_id),
            Err(Cause::Conflict)
        );

        // Apply check MUST also reject rewriting terminal attempt even if proposal check bypassed!
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            9_000 + idx as i64,
            Command {
                id: id(0x42, (idx + 1) as u64),
                issued_at_ns: 9_000 + idx as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::RecordJobAttempt {
                    org,
                    project,
                    job_id,
                    run_id,
                    attempt_id,
                    attempt_no: (idx + 1) as u32,
                    state: JobAttemptState::Succeeded,
                    started_at_ns: 3_000,
                    finished_at_ns: 9_000,
                    exit_code: 99,
                    summary_digest: [0xFF; 32],
                },
            },
        );
        assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
        assert_eq!(
            *state
                .workflow()
                .job_attempt(org, project, job_id, run_id, attempt_id)
                .unwrap(),
            snapshot_before
        );
    }
}

// obligation: C05-7, C08-2
#[test]
fn atomic_outbox_intent_and_fenced_claim_complete_preserves_unknown_delivery_id() {
    let ctl = id(0xC0, 5);
    let org = id(0x01, 5);
    let project = id(0x02, 5);
    let inc_id = id(0x85, 5);
    let intent_id = id(0x61, 5);
    let delivery_id = id(0x62, 5);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Create incident + outbox intent atomically in ONE transaction (`C05-7`).
    let (out, delta, effects, _) = apply_cmd(
        &mut state,
        &mut seq,
        10_000,
        Command {
            id: id(0x60, 1),
            issued_at_ns: 10_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIncident {
                org,
                project,
                incident_id: inc_id,
                severity: 4,
                title: "db-down".to_owned(),
                source_rule_id: None,
                condition_fresh: true,
                outbox_intent: Some(OutboxIntentSpec {
                    intent_id,
                    delivery_id,
                    kind: OutboxIntentKind::IncidentNotification,
                    target_id: id(0x63, 1),
                    payload_digest: [0xAB; 32],
                    payload: b"page-oncall".to_vec(),
                }),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(effects.len(), 1);
    assert!(matches!(
        effects[0],
        ControlEffect::WorkflowOutboxQueued {
            intent_id: iid,
            ..
        } if iid == intent_id
    ));
    let wf_puts = delta
        .mutations
        .iter()
        .filter(|m| m.table == TableKind::Workflow)
        .count();
    assert_eq!(wf_puts, 2, "incident + outbox intent in same tx");

    // Worker 1 claims intent (claim_epoch = 1, lease until 20_000).
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        11_000,
        Command {
            id: id(0x60, 2),
            issued_at_ns: 11_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ClaimOutboxIntent {
                org,
                intent_id,
                worker_id: id(0x64, 1),
                lease_until_ns: 20_000,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state
            .workflow()
            .outbox_intent(org, intent_id)
            .unwrap()
            .claim_epoch,
        1
    );

    // Worker 2 cannot steal active lease before 20_000 (`C08-2`).
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        15_000,
        Command {
            id: id(0x60, 3),
            issued_at_ns: 15_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ClaimOutboxIntent {
                org,
                intent_id,
                worker_id: id(0x64, 2),
                lease_until_ns: 30_000,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));

    // After lease expires (>= 20_000), worker 2 claims with claim_epoch = 2.
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        21_000,
        Command {
            id: id(0x60, 4),
            issued_at_ns: 21_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ClaimOutboxIntent {
                org,
                intent_id,
                worker_id: id(0x64, 2),
                lease_until_ns: 35_000,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state
            .workflow()
            .outbox_intent(org, intent_id)
            .unwrap()
            .claim_epoch,
        2
    );

    // Stale worker 1 completing with claim_epoch = 1 is fenced (`C08-2`)!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        22_000,
        Command {
            id: id(0x60, 5),
            issued_at_ns: 22_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CompleteOutboxIntent {
                org,
                intent_id,
                claim_epoch: 1,
                outcome: OutboxDeliveryOutcome::Accepted,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));

    // Worker 2 completes with `Unknown`: stays visible and preserves exact `delivery_id` (`C08-2`).
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        23_000,
        Command {
            id: id(0x60, 6),
            issued_at_ns: 23_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CompleteOutboxIntent {
                org,
                intent_id,
                claim_epoch: 2,
                outcome: OutboxDeliveryOutcome::Unknown,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let rec = state.workflow().outbox_intent(org, intent_id).unwrap();
    assert_eq!(rec.outcome, OutboxDeliveryOutcome::Unknown);
    assert_eq!(rec.delivery_id, delivery_id);
}

// obligation: C07-2, P-artifacts-4
#[test]
fn artifact_ref_requires_verified_fragments_and_cancel_writes_fence_without_quota_refund() {
    let ctl = id(0xC0, 6);
    let org = id(0x01, 6);
    let project = id(0x02, 6);
    let source = id(0x03, 6);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Reserve quota for artifact upload.
    let res_id = id(0xA1, 6);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x50, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: res_id,
                org,
                project,
                source,
                batch_id: id(0xB1, 6),
                batch_hash: [0x12; 32],
                slot: 3,
                policy_epoch: 1,
                admitted_bytes: 512 * 1024,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let org_quota_before = state
        .quotas()
        .get(QuotaTarget::Org { org })
        .unwrap()
        .bytes_used;
    assert_eq!(org_quota_before, 512 * 1024);

    // Unverified CommitArtifactRef is rejected (`C07-2`, `P-artifacts-4`).
    let art_cancelled = id(0xA2, 1);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_000,
        Command {
            id: id(0x50, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitArtifactRef {
                org,
                project,
                artifact_id: art_cancelled,
                owner_slot: 3,
                reservation_id: res_id,
                fragment_count: 2,
                total_bytes: 512 * 1024,
                content_sha256: [0x34; 32],
                fragments_verified: false,
            },
        },
    );
    assert_eq!(
        out,
        Outcome::applied_rejected(Cause::Invalid(InvalidReason::Batch))
    );
    assert!(
        state
            .workflow()
            .artifact_ref(org, project, art_cancelled)
            .is_none()
    );

    // CancelArtifactRef writes terminal fence WITHOUT refunding quota (`P-artifacts-4`).
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        3_000,
        Command {
            id: id(0x50, 3),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CancelArtifactRef {
                org,
                project,
                artifact_id: art_cancelled,
                owner_slot: 3,
                reservation_id: res_id,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let rec = state
        .workflow()
        .artifact_ref(org, project, art_cancelled)
        .unwrap();
    assert_eq!(rec.state, ArtifactRefState::Cancelled);
    assert!(!rec.quota_refunded);
    assert_eq!(
        state
            .quotas()
            .get(QuotaTarget::Org { org })
            .unwrap()
            .bytes_used,
        org_quota_before,
        "cancel MUST NOT refund quota"
    );

    // Subsequent verified commit against cancelled artifact is refused!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        4_000,
        Command {
            id: id(0x50, 4),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitArtifactRef {
                org,
                project,
                artifact_id: art_cancelled,
                owner_slot: 3,
                reservation_id: res_id,
                fragment_count: 2,
                total_bytes: 512 * 1024,
                content_sha256: [0x34; 32],
                fragments_verified: true,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));

    // Fresh artifact with verified fragments commits cleanly.
    let art_ok = id(0xA2, 2);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        5_000,
        Command {
            id: id(0x50, 5),
            issued_at_ns: 5_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitArtifactRef {
                org,
                project,
                artifact_id: art_ok,
                owner_slot: 3,
                reservation_id: res_id,
                fragment_count: 2,
                total_bytes: 512 * 1024,
                content_sha256: [0x56; 32],
                fragments_verified: true,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state
            .workflow()
            .artifact_ref(org, project, art_ok)
            .unwrap()
            .state,
        ArtifactRefState::Committed
    );
}

// obligation: P-replay-4, O37-1
#[test]
fn replay_index_digest_sealed_1024_bound_rollback_corrupt_and_project_retirement_forgets_at_once() {
    let ctl = id(0xC0, 7);
    let org = id(0x01, 7);
    let project = id(0x02, 7);
    let replay_id = id(0xE1, 7);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Append 1,024 checkpoints (`seq = 0..1024`).
    for cp_seq in 0..(MAX_REPLAY_CHECKPOINTS as u32) {
        let mut digest = [0u8; 32];
        digest[0..4].copy_from_slice(&cp_seq.to_le_bytes());
        digest[31] = 1;
        let (out, delta, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            10_000 + cp_seq as i64,
            Command {
                id: id(0xE2, cp_seq as u64 + 1),
                issued_at_ns: 10_000 + cp_seq as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::AppendReplayCheckpoint {
                    org,
                    project,
                    replay_id,
                    seq: cp_seq,
                    timestamp_ns: 10_000 + cp_seq as i64,
                    chunk_id: id(0xE3, cp_seq as u64 + 1),
                    chunk_digest: digest,
                    retention_deadline_ns: 999_000_000,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
        // Every append touches ONLY 2 workflow keys (1 checkpoint + 1 header), O(1)!
        let wf_puts = delta
            .mutations
            .iter()
            .filter(|m| m.table == TableKind::Workflow)
            .count();
        assert_eq!(wf_puts, 2);
    }

    let (hdr, cps) = state
        .workflow()
        .verify_replay_index(org, project, replay_id)
        .expect("sealed chain verifies");
    assert_eq!(hdr.checkpoint_count, MAX_REPLAY_CHECKPOINTS as u32);
    assert_eq!(cps.len(), MAX_REPLAY_CHECKPOINTS);

    // 1,025th checkpoint (`seq = 1024`) rejected!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        90_000,
        Command {
            id: id(0xE2, 9999),
            issued_at_ns: 90_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AppendReplayCheckpoint {
                org,
                project,
                replay_id,
                seq: MAX_REPLAY_CHECKPOINTS as u32,
                timestamp_ns: 90_000,
                chunk_id: id(0xE3, 9999),
                chunk_digest: [0x99; 32],
                retention_deadline_ns: 999_000_000,
            },
        },
    );
    assert!(matches!(out, Outcome::AppliedRejected(_)));

    // Editing/rolling back checkpoint seq=5 with a different digest -> Cause::Corrupt (`P-replay-4`).
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        90_001,
        Command {
            id: id(0xE2, 9998),
            issued_at_ns: 90_001,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AppendReplayCheckpoint {
                org,
                project,
                replay_id,
                seq: 5,
                timestamp_ns: 10_005,
                chunk_id: id(0xE3, 6),
                chunk_digest: [0xEE; 32],
                retention_deadline_ns: 999_000_000,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Corrupt));

    // Tampering a stored checkpoint row is detected on read as Cause::Corrupt (`P-replay-4`).
    let mut tampered = state.workflow().clone();
    let mut bad_cp = *state
        .workflow()
        .replay_checkpoint(org, project, replay_id, 5)
        .unwrap();
    bad_cp.chunk_digest[0] ^= 0xFF;
    let bad_k =
        sp_control::workflow_ledger::ReplayCheckpointRecord::key_bytes(org, project, replay_id, 5);
    tampered
        .load_row(&bad_k, &bad_cp.encode())
        .expect("load tampered row");
    assert_eq!(
        tampered.verify_replay_index(org, project, replay_id),
        Err(Cause::Corrupt)
    );

    // Project retirement IMMEDIATELY forgets the replay index and all checkpoints (`P-replay-4`).
    let (out, delta, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        95_000,
        Command {
            id: id(0xE4, 1),
            issued_at_ns: 95_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::SetClosingProject {
                org,
                project,
                closing: true,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(
        state
            .workflow()
            .replay_index_header(org, project, replay_id)
            .is_none()
    );
    assert_eq!(
        state
            .workflow()
            .verify_replay_index(org, project, replay_id),
        Err(Cause::NotFound)
    );
    let deleted_wf = delta
        .mutations
        .iter()
        .filter(|m| m.table == TableKind::Workflow && m.value.is_none())
        .count();
    assert_eq!(deleted_wf, MAX_REPLAY_CHECKPOINTS + 1);
}

// obligation: C05-7, D12-9
#[test]
fn lifecycle_evidence_90d_gap_before_expiry_and_admission_backpressure() {
    let ctl = id(0xC0, 8);
    let org = id(0x01, 8);
    let project = id(0x02, 8);
    let other_project = id(0x02, 88);
    let source = id(0x03, 8);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let t0 = 1_000_000_000_000i64;
    for i in 1..=3u64 {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            t0 + i as i64 * 1_000,
            Command {
                id: id(0xF0, i),
                issued_at_ns: t0 + i as i64 * 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::AppendLifecycleEvidence {
                    org,
                    project,
                    source_cursor_index: i * 10,
                    summary_digest: [i as u8; 32],
                    reason: format!("lifecycle-ev-{i}"),
                    outbox_intent: None,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    let ev1 = state
        .workflow()
        .lifecycle_evidence_entry(org, project, 1)
        .unwrap();
    assert_eq!(
        ev1.expires_at_ns,
        ev1.created_at_ns + LIFECYCLE_EVIDENCE_RETENTION_NS
    );

    // Worker checkpoints seq=1 atomically with an outbox intent (`C05-7`).
    let (out, delta, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        t0 + 10_000,
        Command {
            id: id(0xF0, 10),
            issued_at_ns: t0 + 10_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CheckpointLifecycleWorker {
                org,
                project,
                checkpoint_seq: 1,
                outbox_intent: Some(OutboxIntentSpec {
                    intent_id: id(0xF1, 1),
                    delivery_id: id(0xF2, 1),
                    kind: OutboxIntentKind::LifecycleEvidence,
                    target_id: project,
                    payload_digest: [0x11; 32],
                    payload: b"worker-effect-1".to_vec(),
                }),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(
        delta
            .mutations
            .iter()
            .any(|m| m.table == TableKind::Workflow && m.value.is_some())
    );
    assert!(
        state
            .workflow()
            .lifecycle_evidence_entry(org, project, 1)
            .unwrap()
            .processed
    );
    assert!(
        !state
            .workflow()
            .lifecycle_evidence_entry(org, project, 2)
            .unwrap()
            .processed
    );

    // Advance past 90 days while seq=2 and seq=3 are UNPROCESSED, with gap commit blocked (`D12-9`).
    let after_90d = t0 + LIFECYCLE_EVIDENCE_RETENTION_NS + 100_000;
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d,
        Command {
            id: id(0xF0, 11),
            issued_at_ns: after_90d,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ExpireLifecycleEvidence {
                org,
                project,
                now_ns: after_90d,
                gap_commit_allowed: false,
                gap_reason: "gap commit temporarily unavailable".to_owned(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    // Journal held: ZERO records deleted, admission backpressure engaged!
    assert_eq!(state.workflow().lifecycle_evidence().len(), 3);
    assert!(
        state
            .workflow()
            .lifecycle_admission_backpressured(org, project)
    );
    assert_eq!(
        state
            .workflow()
            .lifecycle_backpressure(org, project)
            .unwrap()
            .held_oldest_unprocessed_seq,
        2
    );

    // ReserveAdmission for backpressured project MUST fail `Cause::Overloaded` (`D12-9`)!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d + 1,
        Command {
            id: id(0xF0, 12),
            issued_at_ns: after_90d + 1,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xF3, 1),
                org,
                project,
                source,
                batch_id: id(0xF4, 1),
                batch_hash: [0x22; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 128,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    assert_eq!(
        out,
        Outcome::applied_rejected(Cause::RetryableRefusal(Refusal::Overloaded))
    );

    // Unrelated project is NOT backpressured!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d + 2,
        Command {
            id: id(0xF0, 13),
            issued_at_ns: after_90d + 2,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xF3, 2),
                org,
                project: other_project,
                source,
                batch_id: id(0xF4, 2),
                batch_hash: [0x23; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 128,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Now allow gap commit: explicit durable gap written BEFORE expiry, backpressure cleared!
    let (out, delta, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d + 10,
        Command {
            id: id(0xF0, 14),
            issued_at_ns: after_90d + 10,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ExpireLifecycleEvidence {
                org,
                project,
                now_ns: after_90d + 10,
                gap_commit_allowed: true,
                gap_reason: "90-day expiry after worker lag".to_owned(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    // Verify mutation ordering in WriteDelta: explicit gap PUT precedes expired DELETEs!
    let first_put = delta
        .mutations
        .iter()
        .position(|m| m.table == TableKind::Workflow && m.value.is_some())
        .expect("gap put");
    let first_del = delta
        .mutations
        .iter()
        .position(|m| m.table == TableKind::Workflow && m.value.is_none())
        .expect("expired delete");
    assert!(first_put < first_del, "durable gap must precede expiry");

    assert!(
        !state
            .workflow()
            .lifecycle_admission_backpressured(org, project)
    );
    let gap_seq = state
        .workflow()
        .lifecycle_backpressure(org, project)
        .unwrap()
        .last_gap_seq;
    let gap = state
        .workflow()
        .lifecycle_evidence_entry(org, project, gap_seq)
        .unwrap();
    assert_eq!(gap.kind, LifecycleEvidenceKind::ExplicitGap);
    assert_eq!(gap.reason, "90-day expiry after worker lag");
    assert_eq!(state.workflow().lifecycle_evidence().len(), 1);

    // Admission succeeds again now that backpressure cleared!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d + 20,
        Command {
            id: id(0xF0, 15),
            issued_at_ns: after_90d + 20,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xF3, 3),
                org,
                project,
                source,
                batch_id: id(0xF4, 3),
                batch_hash: [0x24; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 128,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
}

// obligation: O110-20
#[test]
fn entity_deletion_multi_voter_protocol_and_legal_hold_enforcement() {
    let ctl = id(0xC0, 9);
    let org = id(0x01, 9);
    let project = id(0x02, 9);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Seed a replay index and a committed artifact ref.
    let replay_id = id(0xD1, 1);
    let artifact_id = id(0xD1, 2);
    let profile_id = id(0xD1, 3);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0xD2, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AppendReplayCheckpoint {
                org,
                project,
                replay_id,
                seq: 0,
                timestamp_ns: 1_000,
                chunk_id: id(0xD3, 1),
                chunk_digest: [0x44; 32],
                retention_deadline_ns: 99_000_000,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_100,
        Command {
            id: id(0xD2, 2),
            issued_at_ns: 1_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitArtifactRef {
                org,
                project,
                artifact_id,
                owner_slot: 1,
                reservation_id: id(0xD4, 1),
                fragment_count: 1,
                total_bytes: 1024,
                content_sha256: [0x55; 32],
                fragments_verified: true,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Place an active legal hold -> blocks entity deletion!
    let hold_id = id(0xD5, 1);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_200,
        Command {
            id: id(0xD2, 3),
            issued_at_ns: 1_200,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PlaceLegalHold {
                hold: LegalHoldRecord {
                    hold_id,
                    org,
                    project: Some(project),
                    signal: None,
                    time_range: None,
                    active: true,
                    reason: "litigation hold".to_owned(),
                    version: 1,
                },
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    let voters = vec![
        VoterDiskId {
            voter: 1,
            incarnation: 10,
        },
        VoterDiskId {
            voter: 2,
            incarnation: 20,
        },
        VoterDiskId {
            voter: 3,
            incarnation: 30,
        },
    ];
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_300,
        Command {
            id: id(0xD2, 4),
            issued_at_ns: 1_300,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginEntityDeletion {
                op_id: id(0xD6, 1),
                org,
                project,
                kind: EntityKind::Replay,
                entity_id: replay_id,
                coverage_epoch: 1,
                required_voters: voters.clone(),
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Forbidden));

    // Release legal hold and execute entity deletions for Replay, Artifact, Profile.
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_400,
        Command {
            id: id(0xD2, 5),
            issued_at_ns: 1_400,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReleaseLegalHold { hold_id, org },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    for (idx, (kind, entity_id)) in [
        (EntityKind::Replay, replay_id),
        (EntityKind::Artifact, artifact_id),
        (EntityKind::Profile, profile_id),
    ]
    .into_iter()
    .enumerate()
    {
        let op_id = id(0xD6, (idx + 10) as u64);
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            2_000 + idx as i64 * 100,
            Command {
                id: id(0xD7, (idx + 1) as u64),
                issued_at_ns: 2_000 + idx as i64 * 100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::BeginEntityDeletion {
                    op_id,
                    org,
                    project,
                    kind,
                    entity_id,
                    coverage_epoch: 1,
                    required_voters: voters.clone(),
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
        if kind == EntityKind::Replay {
            assert!(
                state
                    .workflow()
                    .replay_index_header(org, project, replay_id)
                    .is_none()
            );
        } else if kind == EntityKind::Artifact {
            assert_eq!(
                state
                    .workflow()
                    .artifact_ref(org, project, artifact_id)
                    .unwrap()
                    .state,
                ArtifactRefState::GcProven
            );
        }

        // Forged voter ack rejected (VoterSelf(2) signing for voter 1).
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            2_010 + idx as i64 * 100,
            Command {
                id: id(0xD8, (idx * 10 + 99) as u64),
                issued_at_ns: 2_010 + idx as i64 * 100,
                scope: CommandScope::VoterSelf { voter: 2 },
                precondition: Precondition::None,
                body: Body::RecordEntityDeletionAck {
                    org,
                    project,
                    op_id,
                    ack: EntityVoterAck {
                        voter: 1,
                        incarnation: 10,
                        generation: 1,
                        cut_index: 50,
                        proof_digest: [0xAB; 32],
                        acked_at_ns: 2_010,
                    },
                },
            },
        );
        assert_eq!(out, Outcome::applied_rejected(Cause::Forbidden));

        // All 3 voters ack with their own VoterSelf scope -> completes with non-zero receipt!
        for (v_idx, d) in voters.iter().enumerate() {
            let (out, _, _, _) = apply_cmd(
                &mut state,
                &mut seq,
                2_020 + (idx * 100 + v_idx) as i64,
                Command {
                    id: id(0xD8, (idx * 10 + v_idx + 1) as u64),
                    issued_at_ns: 2_020 + (idx * 100 + v_idx) as i64,
                    scope: CommandScope::VoterSelf { voter: d.voter },
                    precondition: Precondition::None,
                    body: Body::RecordEntityDeletionAck {
                        org,
                        project,
                        op_id,
                        ack: EntityVoterAck {
                            voter: d.voter,
                            incarnation: d.incarnation,
                            generation: 2,
                            cut_index: 100,
                            proof_digest: [0xA0 + d.voter as u8; 32],
                            acked_at_ns: 2_020,
                        },
                    },
                },
            );
            assert!(matches!(out, Outcome::Applied(_)));
        }
        let rec = state
            .workflow()
            .entity_deletion(org, project, op_id)
            .unwrap();
        assert!(rec.complete);
        assert_ne!(rec.receipt_digest, [0u8; 32]);
        assert_eq!(rec.receipt_digest, rec.compute_receipt_digest());
    }
}

// obligation: O84-2, O85-2
// pending Task 4.7: O108-1
#[test]
fn snapshot_and_reopen_roundtrip_all_phase4_and_phase5_tables_and_legacy_snapshot_compat() {
    let ctl = id(0xC0, 10);
    let cluster = id(0xAA, 10);
    let org = id(0x01, 10);
    let project = id(0x02, 10);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster, 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 8 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(10_001), Path::new("ctl"), cfg.clone())
        .expect("create domain");

    let rule_id = id(0x20, 10);
    let view_id = id(0x25, 10);
    let group_id = id(0x21, 10);
    let inc_id = id(0x85, 10);
    let job_id = id(0x22, 10);
    let run_id = id(0x23, 10);
    let attempt_id = id(0x24, 10);
    let release_id = id(0x31, 10);
    let deploy_id = id(0x32, 10);
    let link_id = id(0x33, 10);
    let webhook_id = id(0x34, 10);
    let dest_id = id(0x35, 10);
    let artifact_id = id(0x36, 10);
    let replay_id = id(0x37, 10);
    let op_id = id(0x38, 10);

    let cmds = vec![
        make_rule_upsert(org, project, rule_id, id(0x10, 1), "latency-alert"),
        Command {
            id: id(0x10, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project,
                rule_id,
                rule_version: 1,
                eval_at_ns: 2_000,
                leader_epoch: 1,
                payload_digest: [0x11; 32],
                status: ConditionStatus::Firing,
                since_ns: 2_000,
                active_series_count: 2,
                condition_payload: b"cond-bytes".to_vec(),
                outbox_intents: vec![RuleOutboxIntent {
                    intent_id: id(0x61, 1),
                    delivery_id: id(0x62, 1),
                    kind: RuleIntentKind::RecordingEmit,
                    target_id: rule_id,
                    payload_digest: [0x12; 32],
                    payload: b"rec-metric".to_vec(),
                }],
            },
        },
        Command {
            id: id(0x10, 3),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertSavedView {
                org,
                project,
                view_id,
                name: "Errors view".to_owned(),
                profile: "logql-loki-3.5.2".to_owned(),
                query_expr: "{service=\"api\"} |= \"error\"".to_owned(),
                owner: id(0x09, 1),
                shared: true,
            },
        },
        Command {
            id: id(0x10, 4),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIssueGroup {
                org,
                project,
                group_id,
                fingerprint: [0x21; 32],
                grouping_version: 1,
                status: IssueStatus::Open,
                owner: Some(id(0x09, 1)),
                title: "NullPointer".to_owned(),
                seen_at_ns: 4_000,
                add_occurrences: 5,
                resolved_in_release: None,
            },
        },
        Command {
            id: id(0x10, 5),
            issued_at_ns: 5_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordIssueGap {
                org,
                project,
                group_id,
                gap_seq: 1,
                start_ns: 4_000,
                end_ns: 5_000,
                reason: "gap-1".to_owned(),
            },
        },
        Command {
            id: id(0x10, 6),
            issued_at_ns: 6_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ApplyIssueCmd {
                org,
                project,
                group_id,
                cmd_id: id(0x63, 1),
                actor: id(0x09, 1),
                action: IssueActionKind::Resolve,
                new_owner: None,
                resolved_in_release: Some(release_id),
                payload_digest: [0x22; 32],
            },
        },
        Command {
            id: id(0x10, 7),
            issued_at_ns: 7_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertIncident {
                org,
                project,
                incident_id: inc_id,
                severity: 3,
                title: "High 5xx".to_owned(),
                source_rule_id: Some(rule_id),
                condition_fresh: true,
                outbox_intent: Some(OutboxIntentSpec {
                    intent_id: id(0x61, 2),
                    delivery_id: id(0x62, 2),
                    kind: OutboxIntentKind::IncidentNotification,
                    target_id: dest_id,
                    payload_digest: [0x23; 32],
                    payload: b"alert-payload".to_vec(),
                }),
            },
        },
        Command {
            id: id(0x10, 8),
            issued_at_ns: 8_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordIncidentLateCmd {
                org,
                project,
                incident_id: inc_id,
                cmd_id: id(0x64, 1),
                actor: id(0x09, 1),
                stale_version: 1,
                reason: "late-ack".to_owned(),
            },
        },
        Command {
            id: id(0x10, 9),
            issued_at_ns: 9_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobDef {
                org,
                project,
                job_id,
                name: "sync-job".to_owned(),
                timezone: "UTC".to_owned(),
                schedule_expr: "0 * * * *".to_owned(),
                grace_ns: 10_000,
                timeout_ns: 60_000,
                overlap_policy: JobOverlapPolicy::Forbid,
                enabled: true,
            },
        },
        Command {
            id: id(0x10, 10),
            issued_at_ns: 10_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobRun {
                org,
                project,
                job_id,
                run_id,
                scheduled_at_ns: 10_000,
                schedule_zone: "UTC".to_owned(),
                schedule_fold: 0,
                state: JobRunState::Succeeded,
            },
        },
        Command {
            id: id(0x10, 11),
            issued_at_ns: 11_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordJobAttempt {
                org,
                project,
                job_id,
                run_id,
                attempt_id,
                attempt_no: 1,
                state: JobAttemptState::Succeeded,
                started_at_ns: 10_000,
                finished_at_ns: 11_000,
                exit_code: 0,
                summary_digest: [0x24; 32],
            },
        },
        Command {
            id: id(0x10, 12),
            issued_at_ns: 12_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertRelease {
                org,
                project,
                release_id,
                version_label: "v1.2.3".to_owned(),
                commit_sha: "abc123def".to_owned(),
                parent_releases: vec![id(0x31, 9)],
            },
        },
        Command {
            id: id(0x10, 13),
            issued_at_ns: 13_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordDeploy {
                org,
                project,
                deploy_id,
                release_id,
                environment: "production".to_owned(),
                actor: id(0x09, 1),
            },
        },
        Command {
            id: id(0x10, 14),
            issued_at_ns: 14_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertGitLabLink {
                org,
                project,
                link_id,
                entity_id: group_id,
                project_path: "acme/backend".to_owned(),
                external_iid: 42,
                external_url: "https://gitlab.example.com/acme/backend/-/issues/42".to_owned(),
            },
        },
        Command {
            id: id(0x10, 15),
            issued_at_ns: 15_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertEventWebhook {
                org,
                project,
                webhook_id,
                name: "ops-hook".to_owned(),
                url: "https://hooks.example.com/events".to_owned(),
                secret_key_id: "key-1".to_owned(),
                events_mask: 0x0F,
                enabled: true,
            },
        },
        Command {
            id: id(0x10, 16),
            issued_at_ns: 16_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertNotificationDest {
                org,
                dest_id,
                name: "oncall-telegram".to_owned(),
                kind: NotificationChannelKind::Telegram,
                endpoint: "https://api.telegram.org/bot".to_owned(),
                secret_ref: "tg-secret-1".to_owned(),
                recipient_tz: "UTC".to_owned(),
                enabled: true,
            },
        },
        Command {
            id: id(0x10, 17),
            issued_at_ns: 17_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitArtifactRef {
                org,
                project,
                artifact_id,
                owner_slot: 2,
                reservation_id: id(0x39, 1),
                fragment_count: 4,
                total_bytes: 768 * 1024,
                content_sha256: [0x66; 32],
                fragments_verified: true,
            },
        },
        Command {
            id: id(0x10, 18),
            issued_at_ns: 18_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AppendReplayCheckpoint {
                org,
                project,
                replay_id,
                seq: 0,
                timestamp_ns: 18_000,
                chunk_id: id(0x3A, 1),
                chunk_digest: [0x77; 32],
                retention_deadline_ns: 900_000_000,
            },
        },
        Command {
            id: id(0x10, 19),
            issued_at_ns: 19_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AppendLifecycleEvidence {
                org,
                project,
                source_cursor_index: 99,
                summary_digest: [0x88; 32],
                reason: "audit-ev".to_owned(),
                outbox_intent: None,
            },
        },
        Command {
            id: id(0x10, 20),
            issued_at_ns: 20_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginEntityDeletion {
                op_id,
                org,
                project,
                kind: EntityKind::Profile,
                entity_id: id(0x3B, 1),
                coverage_epoch: 1,
                required_voters: vec![VoterDiskId {
                    voter: 1,
                    incarnation: 1,
                }],
            },
        },
    ];

    for (idx, cmd) in cmds.into_iter().enumerate() {
        let (out, _) = dom
            .commit_command(cmd, 2_000 + idx as i64 * 1_000, 1)
            .expect("commit");
        assert!(
            matches!(out, Outcome::Applied(_)),
            "cmd {idx} failed: {out:?}"
        );
    }

    let expected_digests = dom.state().table_digests();
    assert_eq!(dom.state().rules().record_count(), 4); // rule, fence, condition, saved_view
    assert_eq!(dom.state().workflow().record_count(), 21); // all 18+ tables populated (incl. 2 outbox intents + backpressure)!

    // 1. Chunked ControlSnapshot encode -> decode -> verify_and_restore round-trip!
    let snap = build_control_snapshot(cluster, 1, dom.state(), CONTROL_SNAPSHOT_CHUNK_TARGET)
        .expect("build snapshot");
    let wire_manifest = snap.manifest.encode();
    let decoded_manifest = ControlSnapshotManifest::decode(&wire_manifest).expect("manifest");
    let decoded_chunks: Vec<ControlSnapshotChunk> = snap
        .chunks
        .iter()
        .map(|c| ControlSnapshotChunk::decode(&c.encode()).expect("chunk"))
        .collect();
    let restored = verify_and_restore_snapshot(
        &ControlSnapshot {
            manifest: decoded_manifest,
            chunks: decoded_chunks,
        },
        RetryConfig::default(),
    )
    .expect("restore snapshot");
    assert_eq!(restored.table_digests(), expected_digests);
    assert_eq!(restored.state_digest(), expected_digests.overall);
    assert!(
        restored
            .workflow()
            .verify_replay_index(org, project, replay_id)
            .is_ok()
    );

    // 2. Real disk close + ControlDomain::open_existing round-trip!
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert_eq!(reopened.state().table_digests(), expected_digests);
    assert_eq!(reopened.state().state_digest(), expected_digests.overall);

    // 3. Backwards-compatible legacy snapshot decoding when rules & workflow are empty!
    let mut legacy_state = ControlState::new(ctl, RetryConfig::default());
    let mut lseq = 0u64;
    let (out, _, _, _) = apply_cmd(
        &mut legacy_state,
        &mut lseq,
        1_000,
        Command {
            id: id(0xEE, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0xEF, 1),
                value: b"legacy-book".to_vec(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let mut legacy_snap =
        build_control_snapshot(cluster, 1, &legacy_state, CONTROL_SNAPSHOT_CHUNK_TARGET)
            .expect("build legacy snap");
    // Re-stamp manifest with pre-Phase-4 20-table state_digest and re-seal chunk/manifest digests.
    legacy_snap.manifest.state_digest = legacy_state.legacy_pre_phase4_state_digest();
    let snap_id = legacy_snap.manifest.identity_digest();
    let mut mh = Sha256::new();
    mh.update(snap_id);
    mh.update(legacy_snap.manifest.total_chunks.to_le_bytes());
    mh.update(legacy_snap.manifest.total_records.to_le_bytes());
    for chunk in &mut legacy_snap.chunks {
        chunk.snapshot_digest = snap_id;
        chunk.chunk_digest = ControlSnapshotChunk::compute_digest(
            &snap_id,
            chunk.chunk_index,
            chunk.total_chunks,
            &chunk.payload,
        );
        mh.update(chunk.chunk_digest);
    }
    legacy_snap.manifest.manifest_digest = mh.finalize().into();

    let restored_legacy =
        verify_and_restore_snapshot(&legacy_snap, RetryConfig::default()).expect("legacy restore");
    assert_eq!(
        restored_legacy.books().get(org, id(0xEF, 1)).unwrap().value,
        b"legacy-book"
    );

    // Tampered state_digest still fails!
    let mut bad_snap = legacy_snap;
    bad_snap.manifest.state_digest[0] ^= 0xFF;
    let bad_id = bad_snap.manifest.identity_digest();
    let mut bmh = Sha256::new();
    bmh.update(bad_id);
    bmh.update(bad_snap.manifest.total_chunks.to_le_bytes());
    bmh.update(bad_snap.manifest.total_records.to_le_bytes());
    for chunk in &mut bad_snap.chunks {
        chunk.snapshot_digest = bad_id;
        chunk.chunk_digest = ControlSnapshotChunk::compute_digest(
            &bad_id,
            chunk.chunk_index,
            chunk.total_chunks,
            &chunk.payload,
        );
        bmh.update(chunk.chunk_digest);
    }
    bad_snap.manifest.manifest_digest = bmh.finalize().into();
    assert_eq!(
        verify_and_restore_snapshot(&bad_snap, RetryConfig::default()),
        Err(SnapshotError::StateDigestMismatch)
    );
}

// obligation: O84-2, O85-2
// pending Task 4.7: O108-1
#[test]
fn upsert_rule_enforces_aggregate_encoded_size_ceiling_and_roundtrips_near_limit() {
    let ctl = id(0xC0, 11);
    let cluster = id(0xAA, 11);
    let org = id(0x01, 11);
    let project = id(0x02, 11);

    // 24 labels + 24 annotations at max KV size (~15.6 KiB) would previously pass validate_shape
    // & ControlEntry::encode (<= 16 KiB) and brick redb/snapshot reload (> 14 KiB MAX_VALUE_BYTES).
    let big_labels: Vec<(String, String)> = (0..24)
        .map(|i| (format!("lbl_{i:02}_{}", "k".repeat(57)), "v".repeat(256)))
        .collect();
    let big_annotations: Vec<(String, String)> = (0..24)
        .map(|i| (format!("ann_{i:02}_{}", "k".repeat(57)), "v".repeat(256)))
        .collect();
    let oversized_rule = Command {
        id: id(0x11, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::UpsertRule {
            org,
            project,
            rule_id: id(0x20, 11),
            kind: RuleKind::Alert,
            name: "oversized-kv-rule".to_owned(),
            profile: "promql-prometheus-3.13.5".to_owned(),
            expr: "up == 0".to_owned(),
            interval_ns: 60_000_000_000,
            for_duration_ns: 0,
            keep_firing_for_ns: 0,
            allow_partial: false,
            enabled: true,
            labels: big_labels,
            annotations: big_annotations,
        },
    };
    assert!(
        oversized_rule.validate_shape().is_err(),
        "oversized RuleDefinition MUST be rejected before commit"
    );
    assert!(oversized_rule.encode().is_err());

    // A rule right near `MAX_RULE_DEF_ENCODED_BYTES` commits AND reloads cleanly from disk & snapshot.
    let fit_labels: Vec<(String, String)> = (0..20)
        .map(|i| (format!("lbl_{i:02}_{}", "k".repeat(50)), "v".repeat(250)))
        .collect();
    let fit_annotations: Vec<(String, String)> = (0..20)
        .map(|i| (format!("ann_{i:02}_{}", "k".repeat(50)), "v".repeat(250)))
        .collect();
    let fit_rule = Command {
        id: id(0x11, 2),
        issued_at_ns: 2_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::UpsertRule {
            org,
            project,
            rule_id: id(0x20, 12),
            kind: RuleKind::Alert,
            name: "near-limit-rule".to_owned(),
            profile: "promql-prometheus-3.13.5".to_owned(),
            expr: "up == 0".to_owned(),
            interval_ns: 60_000_000_000,
            for_duration_ns: 0,
            keep_firing_for_ns: 0,
            allow_partial: false,
            enabled: true,
            labels: fit_labels,
            annotations: fit_annotations,
        },
    };
    fit_rule.validate_shape().expect("near-limit rule valid");

    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster, 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 8 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(11_001), Path::new("ctl"), cfg.clone())
        .expect("create domain");
    let (out, _) = dom.commit_command(fit_rule, 2_000, 1).expect("commit");
    assert!(matches!(out, Outcome::Applied(_)));
    let stored = dom
        .state()
        .rules()
        .rule(org, project, id(0x20, 12))
        .unwrap();
    assert!(stored.encode().len() <= MAX_RULE_DEF_ENCODED_BYTES);
    assert!(stored.encode().len() <= RulesLedger::MAX_VALUE_BYTES);

    let snap = build_control_snapshot(cluster, 1, dom.state(), CONTROL_SNAPSHOT_CHUNK_TARGET)
        .expect("snapshot");
    let restored = verify_and_restore_snapshot(&snap, RetryConfig::default()).expect("restore");
    assert_eq!(restored.state_digest(), dom.state().state_digest());

    let expected_digest = dom.state().state_digest();
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert_eq!(reopened.state().state_digest(), expected_digest);
}

// pending Task 4.7: C07-6, O108-1
#[test]
fn commit_rule_eval_fences_stale_leader_epoch_prevents_time_regression_and_delete_cleans_fences() {
    let ctl = id(0xC0, 12);
    let org = id(0x01, 12);
    let project = id(0x02, 12);
    let rule_id = id(0x20, 12);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        make_rule_upsert(org, project, rule_id, id(0x12, 1), "fenced-rule"),
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Leader epoch 2 commits evaluation at t=120_000 (Firing).
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        120_000,
        Command {
            id: id(0x12, 2),
            issued_at_ns: 120_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project,
                rule_id,
                rule_version: 1,
                eval_at_ns: 120_000,
                leader_epoch: 2,
                payload_digest: [0x22; 32],
                status: ConditionStatus::Firing,
                since_ns: 120_000,
                active_series_count: 3,
                condition_payload: b"firing-120".to_vec(),
                outbox_intents: Vec::new(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Stale leader epoch 1 MUST be fenced even at a brand-new eval timestamp (t=180_000)!
    let (out, _, eff, _) = apply_cmd(
        &mut state,
        &mut seq,
        180_000,
        Command {
            id: id(0x12, 3),
            issued_at_ns: 180_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project,
                rule_id,
                rule_version: 1,
                eval_at_ns: 180_000,
                leader_epoch: 1,
                payload_digest: [0x11; 32],
                status: ConditionStatus::Inactive,
                since_ns: 180_000,
                active_series_count: 0,
                condition_payload: b"stale-leader".to_vec(),
                outbox_intents: vec![RuleOutboxIntent {
                    intent_id: id(0x61, 99),
                    delivery_id: id(0x62, 99),
                    kind: RuleIntentKind::ConditionTransition,
                    target_id: rule_id,
                    payload_digest: [0x11; 32],
                    payload: b"rogue".to_vec(),
                }],
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
    assert!(eff.is_empty());
    assert!(state.workflow().outbox_intents().is_empty());

    // Current leader epoch 2 committing an earlier missed tick (t=90_000) MUST NOT regress
    // live `ConditionState` backwards from t=120_000!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        181_000,
        Command {
            id: id(0x12, 4),
            issued_at_ns: 181_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project,
                rule_id,
                rule_version: 1,
                eval_at_ns: 90_000,
                leader_epoch: 2,
                payload_digest: [0x90; 32],
                status: ConditionStatus::Inactive,
                since_ns: 90_000,
                active_series_count: 0,
                condition_payload: b"old-90".to_vec(),
                outbox_intents: Vec::new(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let cond = state.rules().condition(org, project, rule_id).unwrap();
    assert_eq!(cond.last_eval_at_ns, 120_000);
    assert_eq!(cond.status, ConditionStatus::Firing);
    assert_eq!(cond.payload, b"firing-120");

    // DeleteRule removes all fences for `rule_id` so recreating the same `rule_id` starts clean.
    let (out, delta, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        190_000,
        Command {
            id: id(0x12, 5),
            issued_at_ns: 190_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::DeleteRule {
                org,
                project,
                rule_id,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(state.rules().fences().is_empty());
    let deleted_keys = delta
        .mutations
        .iter()
        .filter(|m| m.table == TableKind::Rules && m.value.is_none())
        .count();
    assert_eq!(deleted_keys, 4); // rule + condition + 2 fences

    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        191_000,
        make_rule_upsert(org, project, rule_id, id(0x12, 6), "recreated-rule"),
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        192_000,
        Command {
            id: id(0x12, 7),
            issued_at_ns: 192_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CommitRuleEval {
                org,
                project,
                rule_id,
                rule_version: 1,
                eval_at_ns: 120_000,
                leader_epoch: 1,
                payload_digest: [0xCC; 32],
                status: ConditionStatus::Pending,
                since_ns: 120_000,
                active_series_count: 1,
                condition_payload: b"recreated".to_vec(),
                outbox_intents: Vec::new(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
}

// obligation: O110-20
#[test]
fn entity_deletion_ack_is_evidence_only_idempotent_and_receipt_immutable_after_completion() {
    let ctl = id(0xC0, 13);
    let org = id(0x01, 13);
    let project = id(0x02, 13);
    let op_id = id(0xD6, 13);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let voters = vec![
        VoterDiskId {
            voter: 1,
            incarnation: 10,
        },
        VoterDiskId {
            voter: 2,
            incarnation: 20,
        },
    ];
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x13, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginEntityDeletion {
                op_id,
                org,
                project,
                kind: EntityKind::Profile,
                entity_id: id(0x3B, 13),
                coverage_epoch: 1,
                required_voters: voters,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let rev_before_acks = state.revision();

    let ack1 = EntityVoterAck {
        voter: 1,
        incarnation: 10,
        generation: 2,
        cut_index: 50,
        proof_digest: [0xA1; 32],
        acked_at_ns: 2_000,
    };
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_000,
        Command {
            id: id(0x13, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::VoterSelf { voter: 1 },
            precondition: Precondition::None,
            body: Body::RecordEntityDeletionAck {
                org,
                project,
                op_id,
                ack: ack1,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    // Evidence-only: global revision MUST NOT bump!
    assert_eq!(state.revision(), rev_before_acks);

    // Identical duplicate ack from voter 1 -> idempotent zero-churn no-op!
    let ver_after_ack1 = state
        .workflow()
        .entity_deletion(org, project, op_id)
        .unwrap()
        .version;
    let (out, delta, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_001,
        Command {
            id: id(0x13, 3),
            issued_at_ns: 2_001,
            scope: CommandScope::VoterSelf { voter: 1 },
            precondition: Precondition::None,
            body: Body::RecordEntityDeletionAck {
                org,
                project,
                op_id,
                ack: ack1,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state
            .workflow()
            .entity_deletion(org, project, op_id)
            .unwrap()
            .version,
        ver_after_ack1
    );
    assert!(
        !delta
            .mutations
            .iter()
            .any(|m| m.table == TableKind::Workflow),
        "duplicate ack must produce zero workflow mutations"
    );

    // Conflicting overwrite of voter 1's proof before completion -> Conflict!
    let mut forged_ack1 = ack1;
    forged_ack1.proof_digest = [0xFF; 32];
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_002,
        Command {
            id: id(0x13, 4),
            issued_at_ns: 2_002,
            scope: CommandScope::VoterSelf { voter: 1 },
            precondition: Precondition::None,
            body: Body::RecordEntityDeletionAck {
                org,
                project,
                op_id,
                ack: forged_ack1,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));

    // Voter 2 acks -> completes with sealed receipt_digest!
    let ack2 = EntityVoterAck {
        voter: 2,
        incarnation: 20,
        generation: 2,
        cut_index: 60,
        proof_digest: [0xA2; 32],
        acked_at_ns: 2_003,
    };
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_003,
        Command {
            id: id(0x13, 5),
            issued_at_ns: 2_003,
            scope: CommandScope::VoterSelf { voter: 2 },
            precondition: Precondition::None,
            body: Body::RecordEntityDeletionAck {
                org,
                project,
                op_id,
                ack: ack2,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(state.revision(), rev_before_acks);
    let sealed_receipt = state
        .workflow()
        .entity_deletion(org, project, op_id)
        .unwrap()
        .receipt_digest;
    assert_ne!(sealed_receipt, [0u8; 32]);

    // Post-completion conflicting ack MUST be rejected and NEVER mutate `receipt_digest`!
    let mut mutated_ack2 = ack2;
    mutated_ack2.cut_index = 999;
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        2_004,
        Command {
            id: id(0x13, 6),
            issued_at_ns: 2_004,
            scope: CommandScope::VoterSelf { voter: 2 },
            precondition: Precondition::None,
            body: Body::RecordEntityDeletionAck {
                org,
                project,
                op_id,
                ack: mutated_ack2,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
    assert_eq!(
        state
            .workflow()
            .entity_deletion(org, project, op_id)
            .unwrap()
            .receipt_digest,
        sealed_receipt
    );
}

// obligation: C05-7, D12-9
#[test]
fn lifecycle_checkpoint_rejects_future_seq_and_out_of_order_expire_holds_backpressure() {
    let ctl = id(0xC0, 14);
    let org = id(0x01, 14);
    let project = id(0x02, 14);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let t0 = 10_000_000_000i64;
    for i in 1..=2u64 {
        let (out, _, _, _) = apply_cmd(
            &mut state,
            &mut seq,
            t0 + i as i64 * 1_000,
            Command {
                id: id(0x14, i),
                issued_at_ns: t0 + i as i64 * 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::AppendLifecycleEvidence {
                    org,
                    project,
                    source_cursor_index: i,
                    summary_digest: [i as u8; 32],
                    reason: format!("ev-{i}"),
                    outbox_intent: None,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }

    // Checkpointing past highest emitted seq (seq=5 when only 1..=2 exist) MUST fail!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        t0 + 5_000,
        Command {
            id: id(0x14, 10),
            issued_at_ns: t0 + 5_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CheckpointLifecycleWorker {
                org,
                project,
                checkpoint_seq: 5,
                outbox_intent: None,
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));

    // Expire past 90d with both seq=1 and seq=2 unprocessed and gap commit blocked.
    let after_90d = t0 + LIFECYCLE_EVIDENCE_RETENTION_NS + 50_000;
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d,
        Command {
            id: id(0x14, 11),
            issued_at_ns: after_90d,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ExpireLifecycleEvidence {
                org,
                project,
                now_ns: after_90d,
                gap_commit_allowed: false,
                gap_reason: "gap blocked".to_owned(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(
        state
            .workflow()
            .lifecycle_admission_backpressured(org, project)
    );
    assert_eq!(
        state
            .workflow()
            .lifecycle_backpressure(org, project)
            .unwrap()
            .held_oldest_unprocessed_seq,
        1
    );

    // Worker processes ONLY seq=1, leaving seq=2 STILL expired and unprocessed!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d + 1,
        Command {
            id: id(0x14, 12),
            issued_at_ns: after_90d + 1,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CheckpointLifecycleWorker {
                org,
                project,
                checkpoint_seq: 1,
                outbox_intent: None,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Out-of-order earlier `now_ns` MUST NOT clear backpressure while seq=2 is still expired & unprocessed!
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        after_90d + 2,
        Command {
            id: id(0x14, 13),
            issued_at_ns: after_90d + 2,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ExpireLifecycleEvidence {
                org,
                project,
                now_ns: t0 + 1,
                gap_commit_allowed: false,
                gap_reason: "out-of-order clock".to_owned(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(
        state
            .workflow()
            .lifecycle_admission_backpressured(org, project),
        "backpressure must remain engaged while seq=2 is expired and unprocessed"
    );
    assert_eq!(
        state
            .workflow()
            .lifecycle_backpressure(org, project)
            .unwrap()
            .held_oldest_unprocessed_seq,
        2
    );
}

// obligation: C07-2, P-artifacts-4, P-ingest-2
#[test]
fn artifact_ref_rejects_fragment_size_overflow_and_job_attempt_rejects_backwards_transition() {
    let ctl = id(0xC0, 15);
    let org = id(0x01, 15);
    let project = id(0x02, 15);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1 fragment claiming > 256 KiB violates `MAX_ARTIFACT_FRAGMENT_BYTES` (`C07-2`, `P-artifacts-4`).
    let bad_art = Command {
        id: id(0x15, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::CommitArtifactRef {
            org,
            project,
            artifact_id: id(0xA2, 15),
            owner_slot: 0,
            reservation_id: id(0xA1, 15),
            fragment_count: 1,
            total_bytes: MAX_ARTIFACT_FRAGMENT_BYTES + 1,
            content_sha256: [0x11; 32],
            fragments_verified: true,
        },
    };
    assert!(bad_art.validate_shape().is_err());

    // Job attempt rejects Running -> Pending regression and attempt_no mutation (`P-ingest-2`).
    let job_id = id(0x22, 15);
    let run_id = id(0x23, 15);
    let attempt_id = id(0x24, 15);
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x15, 2),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobDef {
                org,
                project,
                job_id,
                name: "job".to_owned(),
                timezone: "UTC".to_owned(),
                schedule_expr: "* * * * *".to_owned(),
                grace_ns: 0,
                timeout_ns: 60_000,
                overlap_policy: JobOverlapPolicy::Forbid,
                enabled: true,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_001,
        Command {
            id: id(0x15, 3),
            issued_at_ns: 1_001,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::UpsertJobRun {
                org,
                project,
                job_id,
                run_id,
                scheduled_at_ns: 1_001,
                schedule_zone: "UTC".to_owned(),
                schedule_fold: 0,
                state: JobRunState::Running,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_002,
        Command {
            id: id(0x15, 4),
            issued_at_ns: 1_002,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordJobAttempt {
                org,
                project,
                job_id,
                run_id,
                attempt_id,
                attempt_no: 1,
                state: JobAttemptState::Running,
                started_at_ns: 1_002,
                finished_at_ns: 0,
                exit_code: 0,
                summary_digest: [0x11; 32],
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Backwards Running -> Pending rejected.
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_003,
        Command {
            id: id(0x15, 5),
            issued_at_ns: 1_003,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordJobAttempt {
                org,
                project,
                job_id,
                run_id,
                attempt_id,
                attempt_no: 1,
                state: JobAttemptState::Pending,
                started_at_ns: 1_002,
                finished_at_ns: 0,
                exit_code: 0,
                summary_digest: [0x11; 32],
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));

    // Mutating attempt_no rejected.
    let (out, _, _, _) = apply_cmd(
        &mut state,
        &mut seq,
        1_004,
        Command {
            id: id(0x15, 6),
            issued_at_ns: 1_004,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordJobAttempt {
                org,
                project,
                job_id,
                run_id,
                attempt_id,
                attempt_no: 2,
                state: JobAttemptState::Running,
                started_at_ns: 1_002,
                finished_at_ns: 0,
                exit_code: 0,
                summary_digest: [0x11; 32],
            },
        },
    );
    assert_eq!(out, Outcome::applied_rejected(Cause::Conflict));
}

// obligation: O84-2, O85-2, P-replay-4
#[test]
fn scrub_erased_scopes_removes_erased_phase4_and_phase5_records_and_keeps_survivors() {
    let ctl = id(0xC0, 16);
    let cluster = id(0xAA, 16);
    let org = id(0x01, 16);
    let erased_proj = id(0x02, 16);
    let survivor_proj = id(0x02, 17);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster, 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 8 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(16_001), Path::new("ctl"), cfg.clone())
        .expect("create domain");

    for (idx, proj) in [erased_proj, survivor_proj].into_iter().enumerate() {
        let base = (idx as u64 + 1) * 10;
        let rid = id(0x20, base);
        let inc = id(0x85, base);
        let rep = id(0xE1, base);
        for cmd in [
            make_rule_upsert(org, proj, rid, id(0x16, base + 1), "scrub-rule"),
            Command {
                id: id(0x16, base + 2),
                issued_at_ns: 2_000 + base as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::CommitRuleEval {
                    org,
                    project: proj,
                    rule_id: rid,
                    rule_version: 1,
                    eval_at_ns: 2_000 + base as i64,
                    leader_epoch: 1,
                    payload_digest: [0x11; 32],
                    status: ConditionStatus::Firing,
                    since_ns: 2_000,
                    active_series_count: 1,
                    condition_payload: vec![0xAB; 64],
                    outbox_intents: Vec::new(),
                },
            },
            Command {
                id: id(0x16, base + 3),
                issued_at_ns: 3_000 + base as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::UpsertIncident {
                    org,
                    project: proj,
                    incident_id: inc,
                    severity: 3,
                    title: "scrub-inc".to_owned(),
                    source_rule_id: Some(rid),
                    condition_fresh: true,
                    outbox_intent: Some(OutboxIntentSpec {
                        intent_id: id(0x61, base),
                        delivery_id: id(0x62, base),
                        kind: OutboxIntentKind::IncidentNotification,
                        target_id: id(0x63, base),
                        payload_digest: [0x22; 32],
                        payload: b"notify".to_vec(),
                    }),
                },
            },
            Command {
                id: id(0x16, base + 4),
                issued_at_ns: 4_000 + base as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::AppendReplayCheckpoint {
                    org,
                    project: proj,
                    replay_id: rep,
                    seq: 0,
                    timestamp_ns: 4_000,
                    chunk_id: id(0xE3, base),
                    chunk_digest: [0x33; 32],
                    retention_deadline_ns: 99_000_000,
                },
            },
        ] {
            let (out, _) = dom
                .commit_command(cmd, 5_000 + base as i64, 1)
                .expect("commit");
            assert!(matches!(out, Outcome::Applied(_)));
        }
    }

    // Begin project erasure for `erased_proj` (forgets its replay index immediately and marks scope erased).
    let (out, _) = dom
        .commit_command(
            Command {
                id: id(0x16, 99),
                issued_at_ns: 10_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::BeginErasureOp {
                    op_id: id(0xD9, 1),
                    coverage_epoch: 1,
                    group: ctl,
                    mode: ControlErasureMode::RetireProject {
                        org,
                        project: erased_proj,
                    },
                    deny_fence_index: 1,
                    deny_epoch: 1,
                    initial_voters: vec![VoterDiskId {
                        voter: 1,
                        incarnation: 1,
                    }],
                },
            },
            10_000,
            1,
        )
        .expect("begin erasure");
    assert!(matches!(out, Outcome::Applied(_)));
    assert!(
        dom.state()
            .workflow()
            .replay_index_header(org, erased_proj, id(0xE1, 10))
            .is_none()
    );

    let report = dom.scrub_erased_scopes().expect("scrub");
    assert!(report.records_scrubbed >= 5);

    // Reopen from disk: erased project has ZERO records; survivor project is 100% intact!
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert!(
        reopened
            .state()
            .rules()
            .rule(org, erased_proj, id(0x20, 10))
            .is_none()
    );
    assert_eq!(
        reopened
            .state()
            .rules()
            .project_condition_state_bytes(org, erased_proj),
        0
    );
    assert_eq!(
        reopened
            .state()
            .workflow()
            .project_incident_count(org, erased_proj),
        0
    );
    assert!(
        reopened
            .state()
            .workflow()
            .outbox_intent(org, id(0x61, 10))
            .is_none()
    );

    assert!(
        reopened
            .state()
            .rules()
            .rule(org, survivor_proj, id(0x20, 20))
            .is_some()
    );
    assert!(
        reopened
            .state()
            .rules()
            .project_condition_state_bytes(org, survivor_proj)
            > 0
    );
    assert_eq!(
        reopened
            .state()
            .workflow()
            .project_incident_count(org, survivor_proj),
        1
    );
    assert!(
        reopened
            .state()
            .workflow()
            .outbox_intent(org, id(0x61, 20))
            .is_some()
    );
    assert!(
        reopened
            .state()
            .workflow()
            .verify_replay_index(org, survivor_proj, id(0xE1, 20))
            .is_ok()
    );
}
