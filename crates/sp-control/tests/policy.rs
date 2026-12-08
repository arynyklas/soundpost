//! Policy caps, lowered caps, global vs per-object preconditions, and append-only audit deltas
//! (`plan2` Task 2.18).
//!
//! Covers obligations `C12-3`, `C12-16`, `O82-1`, and `O49-1`.

use std::path::Path;

use sp_control::apply::apply_entry;
use sp_control::audit::{AuditAction, AuditRecord};
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::policy::SourcePolicyRecord;
use sp_control::reserve::{CancelPhase, QuotaTarget, canonical_series_id};
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_control::table::{LedgerTable, TableKind};
use sp_model::{Code, Id, Outcome};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::reservation::{CancelEvidence, CancelEvidenceOutcome};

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
    cmd: Command,
) -> (
    Outcome<sp_control::command::CommandResult>,
    sp_control::table::WriteDelta,
) {
    *seq += 1;
    let entry = ControlEntry {
        admission_seq: *seq,
        admitted_at_ns: 10_000 + (*seq as i64) * 100,
        term: 1,
        index: *seq,
        command: cmd,
    };
    let (out, delta, _) = apply_entry(state, &entry);
    (out, delta)
}

// obligation: C12-3
#[test]
fn caps_derive_from_the_first_admitted_policy_tighten_to_the_minimum_and_are_not_raised_by_a_policy_increase()
 {
    let ctl = id(0xC0, 10);
    let org = id(0x01, 10);
    let project = id(0x02, 10);
    let source = id(0x03, 10);
    let principal = id(0x09, 10);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let org_target = QuotaTarget::Org { org };
    let proj_target = QuotaTarget::Project { org, project };
    let src_target = QuotaTarget::Source {
        org,
        project,
        source,
    };
    let pol_key = RecordKey::SourcePolicy {
        org,
        project,
        source,
    };

    // 1. First admitted source policy sets derived initial caps on Org, Project, and Source: (10_000, 50, 20).
    let (out1, _) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x11, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(pol_key.clone(), 0),
            body: Body::PolicyChange {
                org,
                project,
                source,
                policy_revision: 1,
                policy_hash: [0xA1; 32],
                tier: 1,
                byte_cap: 10_000,
                series_cap: 50,
                field_cap: 20,
                operation_id: None,
                target_slots: Vec::new(),
            },
        },
    );
    assert!(matches!(out1, Outcome::Applied(_)));
    let pol: &SourcePolicyRecord = state.policies().get(org, project, source).expect("policy");
    assert_eq!(pol.policy_epoch, 2);
    assert_eq!(pol.version, 1);
    for t in [org_target, proj_target, src_target] {
        let q = state.quotas().get(t).expect("derived quota");
        assert_eq!((q.byte_cap, q.series_cap, q.field_cap), (10_000, 50, 20));
        assert_eq!(q.source_tier, 1);
    }

    // 2. Policy increase alone (50_000, 200, 100, tier=2) MUST NOT raise shared Org/Project caps,
    //    while the Source tier follows its current fenced source policy (contracts.md L218, C12-3, C12-16)!
    let (out2, _) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x11, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(pol_key.clone(), 1),
            body: Body::PolicyChange {
                org,
                project,
                source,
                policy_revision: 2,
                policy_hash: [0xA2; 32],
                tier: 2,
                byte_cap: 50_000,
                series_cap: 200,
                field_cap: 100,
                operation_id: None,
                target_slots: Vec::new(),
            },
        },
    );
    assert!(matches!(out2, Outcome::Applied(_)));
    for shared in [org_target, proj_target] {
        let q = state.quotas().get(shared).expect("shared quota");
        assert_eq!(
            (q.byte_cap, q.series_cap, q.field_cap),
            (10_000, 50, 20),
            "policy increase alone must never raise shared Org/Project caps"
        );
    }
    let src_q2 = state.quotas().get(src_target).expect("source quota");
    assert_eq!(
        (src_q2.byte_cap, src_q2.series_cap, src_q2.field_cap),
        (50_000, 200, 100),
        "source tier must follow its current fenced policy including authorized increases"
    );
    assert_eq!(src_q2.source_tier, 2);

    // 3. Policy tightening (4_000, 30, 25) tightens shared Org/Project each dimension independently
    //    to the minimum (4_000, 30, 20) while source follows (4_000, 30, 25)!
    let (out3, _) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x11, 3),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(pol_key.clone(), 2),
            body: Body::PolicyChange {
                org,
                project,
                source,
                policy_revision: 3,
                policy_hash: [0xA3; 32],
                tier: 1,
                byte_cap: 4_000,
                series_cap: 30,
                field_cap: 25,
                operation_id: None,
                target_slots: Vec::new(),
            },
        },
    );
    assert!(matches!(out3, Outcome::Applied(_)));
    for shared in [org_target, proj_target] {
        let q = state.quotas().get(shared).expect("quota after tighten");
        assert_eq!(
            (q.byte_cap, q.series_cap, q.field_cap),
            (4_000, 30, 20),
            "unconfigured shared caps must tighten to element-wise minimum"
        );
    }
    let src_q3 = state.quotas().get(src_target).expect("src after tighten");
    assert_eq!(
        (src_q3.byte_cap, src_q3.series_cap, src_q3.field_cap),
        (4_000, 30, 25)
    );

    // 4. An authorized audited `SetQuota` explicitly raises Org cap to (60_000, 500, 200),
    //    and once explicitly configured, a subsequent restrictive source policy (2_000, 10, 10)
    //    MUST NOT overwrite or tighten the explicit Org quota!
    let org_ver = state.quotas().version(org_target);
    let (out4, _) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x11, 4),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(RecordKey::Quota { target: org_target }, org_ver),
            body: Body::SetQuota {
                target: org_target,
                byte_cap: 60_000,
                series_cap: 500,
                field_cap: 200,
                principal,
                audit_id: id(0x12, 4),
                request_id: id(0x13, 4),
                reason: "operator-explicit-org-cap".to_owned(),
            },
        },
    );
    assert!(matches!(out4, Outcome::Applied(_)));
    let (out5, _) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x11, 5),
            issued_at_ns: 5_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(pol_key, 3),
            body: Body::PolicyChange {
                org,
                project,
                source,
                policy_revision: 4,
                policy_hash: [0xA4; 32],
                tier: 3,
                byte_cap: 2_000,
                series_cap: 10,
                field_cap: 10,
                operation_id: None,
                target_slots: Vec::new(),
            },
        },
    );
    assert!(matches!(out5, Outcome::Applied(_)));
    let org_q5 = state.quotas().get(org_target).expect("explicit org quota");
    assert_eq!(
        (org_q5.byte_cap, org_q5.series_cap, org_q5.field_cap),
        (60_000, 500, 200),
        "explicitly configured Org quota must remain authoritative against source policy changes"
    );
    let proj_q5 = state
        .quotas()
        .get(proj_target)
        .expect("unconfigured proj quota");
    assert_eq!(
        (proj_q5.byte_cap, proj_q5.series_cap, proj_q5.field_cap),
        (2_000, 10, 10),
        "unconfigured Project quota continues tightening to minimum"
    );
    let src_q5 = state.quotas().get(src_target).expect("src final");
    assert_eq!(
        (src_q5.byte_cap, src_q5.series_cap, src_q5.field_cap),
        (2_000, 10, 10)
    );
    assert_eq!(src_q5.source_tier, 3);
}

// obligation: C12-16
#[test]
fn lowering_a_cap_denies_excess_and_never_refunds_or_erases() {
    let ctl = id(0xC0, 11);
    let org = id(0x01, 11);
    let project = id(0x02, 11);
    let source = id(0x03, 11);
    let principal = id(0x09, 11);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let target = QuotaTarget::Project { org, project };
    let (out, _) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x20, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(RecordKey::Quota { target }, 0),
            body: Body::SetQuota {
                target,
                byte_cap: 1_000,
                series_cap: 5,
                field_cap: 10,
                principal,
                audit_id: id(0x21, 1),
                request_id: id(0x22, 1),
                reason: "initial-cap".to_owned(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Admit 800 bytes and 3 canonical series, then finalize consumption.
    let s1 = canonical_series_id(org, project, b"m:a=1");
    let s2 = canonical_series_id(org, project, b"m:a=2");
    let s3 = canonical_series_id(org, project, b"m:a=3");
    let res1 = id(0xA1, 11);
    let batch1 = id(0xB1, 11);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 2),
                issued_at_ns: 1_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: res1,
                    org,
                    project,
                    source,
                    batch_id: batch1,
                    batch_hash: [0x11; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 800,
                    new_canonical_series_ids: vec![s1, s2, s3],
                    new_fields_count: 4,
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 3),
                issued_at_ns: 1_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::FinalizeAdmission {
                    group: id(0xD0, 11),
                    slot: 0,
                    index: 1,
                    reservation_id: res1,
                    batch_id: batch1,
                    org,
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));

    // Now lower the project cap BELOW already-admitted usage (500 bytes, 2 series, 2 fields).
    let q_ver = state.quotas().version(target);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 4),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Quota { target }, q_ver),
                body: Body::SetQuota {
                    target,
                    byte_cap: 500,
                    series_cap: 2,
                    field_cap: 2,
                    principal,
                    audit_id: id(0x21, 4),
                    request_id: id(0x22, 4),
                    reason: "lower-cap-below-usage".to_owned(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));

    // Existing usage, reservation, and canonical series MUST NOT be refunded or erased!
    let q_after = state.quotas().get(target).expect("quota");
    assert_eq!(q_after.byte_cap, 500);
    assert_eq!(
        q_after.bytes_used, 800,
        "lowering cap must never refund bytes"
    );
    assert_eq!(
        q_after.series_used, 3,
        "lowering cap must never erase series charge"
    );
    assert_eq!(
        q_after.fields_used, 4,
        "lowering cap must never erase field charge"
    );
    assert!(state.reservations().get(res1).is_some());
    assert_eq!(state.series().project_cardinality(org, project), 3);
    assert!(state.series().contains(org, project, s1));
    assert!(state.series().contains(org, project, s2));
    assert!(state.series().contains(org, project, s3));

    // Any further excess admission is explicitly denied with QuotaExceeded!
    let excess = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x20, 5),
            issued_at_ns: 2_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA1, 12),
                org,
                project,
                source,
                batch_id: id(0xB1, 12),
                batch_hash: [0x22; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 1,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    )
    .0;
    assert_eq!(excess.fault().map(|f| f.code()), Some(Code::Quota));

    // Interleaved cap-lowering with an in-flight ambiguous reservation + fenced release:
    // Raise project cap to 1_100, reserve an in-flight 200-byte reservation `res_inflight`
    // (total bytes_used = 1_000), lower cap back to 600, then release `res_inflight` via fence:
    // bytes_used must drop cleanly to 800 (no underflow), committed usage stays intact, and
    // new admissions remain denied above the lowered 600 cap.
    let q_ver = state.quotas().version(target);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 6),
                issued_at_ns: 2_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Quota { target }, q_ver),
                body: Body::SetQuota {
                    target,
                    byte_cap: 1_100,
                    series_cap: 5,
                    field_cap: 10,
                    principal,
                    audit_id: id(0x21, 6),
                    request_id: id(0x22, 6),
                    reason: "raise-temporarily".to_owned(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    let res_inflight = id(0xA1, 99);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 7),
                issued_at_ns: 2_300,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: res_inflight,
                    org,
                    project,
                    source,
                    batch_id: id(0xB1, 99),
                    batch_hash: [0x99; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 200,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert_eq!(state.quotas().get(target).expect("q").bytes_used, 1_000);
    let q_ver = state.quotas().version(target);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 8),
                issued_at_ns: 2_400,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Quota { target }, q_ver),
                body: Body::SetQuota {
                    target,
                    byte_cap: 600,
                    series_cap: 2,
                    field_cap: 2,
                    principal,
                    audit_id: id(0x21, 8),
                    request_id: id(0x22, 8),
                    reason: "lower-while-inflight".to_owned(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 9),
                issued_at_ns: 2_500,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: res_inflight,
                    },
                    1,
                ),
                body: Body::CancelReservation {
                    reservation_id: res_inflight,
                    org,
                    phase: CancelPhase::Begin,
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, 10),
                issued_at_ns: 2_600,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: res_inflight,
                    },
                    2,
                ),
                body: Body::CancelReservation {
                    reservation_id: res_inflight,
                    org,
                    phase: CancelPhase::Complete {
                        evidence: CancelEvidence {
                            reservation_id: res_inflight,
                            group: id(0xD0, 11),
                            slot: 0,
                            fence_index: 5,
                            read_index: 5,
                            outcome: CancelEvidenceOutcome::FenceWon,
                            linearizable: true,
                        },
                    },
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    let q_final = state.quotas().get(target).expect("q");
    assert_eq!(q_final.byte_cap, 600);
    assert_eq!(q_final.bytes_used, 800);
    let excess2 = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x20, 11),
            issued_at_ns: 2_700,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA1, 100),
                org,
                project,
                source,
                batch_id: id(0xB1, 100),
                batch_hash: [0x77; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 1,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    )
    .0;
    assert_eq!(excess2.fault().map(|f| f.code()), Some(Code::Quota));
}

// obligation: O82-1
#[test]
fn scope_deletion_keeps_the_global_revision_precondition_while_admin_and_policy_writes_use_per_object_preconditions()
 {
    let ctl = id(0xC0, 12);
    let org = id(0x01, 12);
    let project = id(0x02, 12);
    let source = id(0x03, 12);
    let principal = id(0x09, 12);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1. Seed a policy object and a quota object at version 1.
    let pol_key = RecordKey::SourcePolicy {
        org,
        project,
        source,
    };
    let quota_target = QuotaTarget::Org { org };
    let quota_key = RecordKey::Quota {
        target: quota_target,
    };
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x30, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(pol_key.clone(), 0),
                body: Body::PolicyChange {
                    org,
                    project,
                    source,
                    policy_revision: 1,
                    policy_hash: [1; 32],
                    tier: 1,
                    byte_cap: 10_000,
                    series_cap: 10,
                    field_cap: 10,
                    operation_id: None,
                    target_slots: Vec::new(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert_eq!(state.quotas().version(quota_target), 1);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x30, 2),
                issued_at_ns: 1_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(quota_key.clone(), 1),
                body: Body::SetQuota {
                    target: quota_target,
                    byte_cap: 20_000,
                    series_cap: 20,
                    field_cap: 20,
                    principal,
                    audit_id: id(0x31, 2),
                    request_id: id(0x32, 2),
                    reason: "seed-quota".to_owned(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert_eq!(state.quotas().version(quota_target), 2);

    let rev_before_churn = state.revision();

    // 2. Interleave 5 unrelated admin writes to OTHER objects, advancing global revision by 5.
    for i in 1..=5u64 {
        assert!(matches!(
            apply_cmd(
                &mut state,
                &mut seq,
                Command {
                    id: id(0x30, 10 + i),
                    issued_at_ns: 2_000 + i as i64,
                    scope: CommandScope::InstanceAdmin,
                    precondition: Precondition::None,
                    body: Body::PutInstanceRecord {
                        key: format!("unrelated-{i}"),
                        value: b"churn".to_vec(),
                    },
                }
            )
            .0,
            Outcome::Applied(_)
        ));
    }
    assert_eq!(state.revision(), rev_before_churn + 5);

    // 3. Admin quota write and policy write using PER-OBJECT preconditions STILL SUCCEED despite global revision churn!
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x30, 21),
                issued_at_ns: 3_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(quota_key.clone(), 2),
                body: Body::SetQuota {
                    target: quota_target,
                    byte_cap: 18_000,
                    series_cap: 20,
                    field_cap: 20,
                    principal,
                    audit_id: id(0x31, 21),
                    request_id: id(0x32, 21),
                    reason: "per-obj-update".to_owned(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x30, 20),
                issued_at_ns: 3_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(pol_key.clone(), 1),
                body: Body::PolicyChange {
                    org,
                    project,
                    source,
                    policy_revision: 2,
                    policy_hash: [2; 32],
                    tier: 1,
                    byte_cap: 9_000,
                    series_cap: 10,
                    field_cap: 10,
                    operation_id: None,
                    target_slots: Vec::new(),
                },
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    // Reusing the old per-object version 1 NOW conflicts because THAT object changed!
    let stale_pol = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x30, 22),
            issued_at_ns: 3_200,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(pol_key, 1),
            body: Body::PolicyChange {
                org,
                project,
                source,
                policy_revision: 3,
                policy_hash: [3; 32],
                tier: 1,
                byte_cap: 8_000,
                series_cap: 10,
                field_cap: 10,
                operation_id: None,
                target_slots: Vec::new(),
            },
        },
    )
    .0;
    assert_eq!(stale_pol.fault().map(|f| f.code()), Some(Code::Conflict));

    // 4. Scope deletion STRICTLY requires Precondition::Global(current_revision)!
    let op_id = id(0x33, 1);
    for bad_pre in [
        Precondition::None,
        Precondition::Version(RecordKey::OrgAuthority { org }, 1),
        Precondition::Records(vec![(RecordKey::OrgAuthority { org }, 1)]),
    ] {
        let cmd_id = id(0x30, 30 + seq);
        let r = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: cmd_id,
                issued_at_ns: 4_000,
                scope: CommandScope::OrgScoped { org },
                precondition: bad_pre,
                body: Body::DeleteScope {
                    operation_id: op_id,
                    org,
                    project: Some(project),
                    target_slots: vec![0, 1],
                },
            },
        )
        .0;
        assert_eq!(
            r.fault().map(|f| f.code()),
            Some(Code::Invalid),
            "DeleteScope without Global precondition must be refused Invalid, got {r:?}"
        );
    }

    // Stale Global revision precondition -> Conflict!
    let stale_global = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x30, 40),
            issued_at_ns: 4_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Global(rev_before_churn),
            body: Body::DeleteScope {
                operation_id: op_id,
                org,
                project: Some(project),
                target_slots: vec![0, 1],
            },
        },
    )
    .0;
    assert_eq!(stale_global.fault().map(|f| f.code()), Some(Code::Conflict));

    // Exact current Global revision precondition -> Applied!
    let cur_rev = state.revision();
    let ok_del = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x30, 99),
            issued_at_ns: 4_200,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Global(cur_rev),
            body: Body::DeleteScope {
                operation_id: op_id,
                org,
                project: Some(project),
                target_slots: vec![0, 1],
            },
        },
    )
    .0;
    assert!(matches!(ok_del, Outcome::Applied(_)));
    assert!(state.sagas().get(op_id).is_some());
}

fn measure_audit_append_cost(prior: usize, samples: usize) -> f64 {
    let ctl = id(0xC0, 13);
    let org = id(0x01, 13);
    let principal = id(0x09, 13);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 13), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 128,
            max_tail_bytes: 1024 * 1024,
        },
        segment_bytes: 16 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(1301), Path::new("ctl"), cfg).expect("create");
    dom.seed_audit_fixture(org, principal, prior)
        .expect("seed audits");

    let pinned = dom.pin_reader().expect("pin");
    let mut rng = Seed(1302).rng();
    let before = dom.bytes_submitted();
    for i in 1..=samples as u64 {
        let cmd_id = Id::random(&mut rng);
        let cmd = Command {
            id: cmd_id,
            issued_at_ns: 50_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::Audit {
                audit_id: Id::random(&mut rng),
                principal,
                org,
                action: AuditAction::ElevatedRead,
                target_id: org,
                policy_epoch: 1,
                outcome_code: 0,
                request_id: cmd_id,
                reason: "elevated-read-audit".to_owned(),
            },
        };
        let (out, _) = dom
            .commit_command(cmd, 50_000 + i as i64, 1)
            .expect("commit audit");
        assert!(matches!(out, Outcome::Applied(_)));
    }
    let total = dom.bytes_submitted() - before;
    drop(pinned);
    total as f64 / samples as f64
}

// obligation: O49-1
#[test]
fn an_audit_delta_is_appended_without_rewriting_prior_state() {
    let ctl = id(0xC0, 14);
    let org = id(0x01, 14);
    let principal = id(0x09, 14);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Append 100 prior audit records.
    for i in 1..=100u64 {
        let (out, _) = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x40, i),
                issued_at_ns: 1_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::Audit {
                    audit_id: id(0x41, i),
                    principal,
                    org,
                    action: AuditAction::ElevatedRead,
                    target_id: org,
                    policy_epoch: 1,
                    outcome_code: 0,
                    request_id: id(0x42, i),
                    reason: format!("prior-{i}"),
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    let prior_snapshot: Vec<AuditRecord> = state.audits().iter().map(|(_, r)| r.clone()).collect();

    // Append record #101: MUST touch ONLY 1 audit key (seq = 101) and NEVER rewrite prior 1..=100!
    let (out101, delta) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x40, 101),
            issued_at_ns: 9_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::Audit {
                audit_id: id(0x41, 101),
                principal,
                org,
                action: AuditAction::ElevatedRead,
                target_id: org,
                policy_epoch: 1,
                outcome_code: 0,
                request_id: id(0x42, 101),
                reason: "delta-101".to_owned(),
            },
        },
    );
    assert!(matches!(out101, Outcome::Applied(_)));
    assert_eq!(
        state.audits().touched_keys(),
        1,
        "only 1 audit record key touched"
    );
    let audit_muts: Vec<_> = delta
        .mutations
        .iter()
        .filter(|m| m.table == TableKind::Audit)
        .collect();
    assert_eq!(audit_muts.len(), 1);
    assert_eq!(audit_muts[0].key, AuditRecord::key_bytes(101));
    assert_eq!(delta.touched_keys(), 2, "1 audit key + 1 retry key only");

    // Every prior audit record 1..=100 is byte-for-byte unchanged.
    for prior in &prior_snapshot {
        assert_eq!(state.audits().get(prior.seq), Some(prior));
    }

    // Durable disk-level proof: bytes per appended audit delta stays O(1) at 1,000 vs 20,000 prior records!
    let avg_small = measure_audit_append_cost(1_000, 160);
    let avg_large = measure_audit_append_cost(20_000, 160);
    let ratio = avg_large / avg_small;
    assert!(
        (1.0 / 1.25..=1.25).contains(&ratio),
        "audit append cost grew with history: 1,000 -> {avg_small:.0} B vs 20,000 -> {avg_large:.0} B (ratio {ratio:.3})"
    );
}
