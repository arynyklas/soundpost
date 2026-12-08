//! Barrier saga phase reporting and cancellation fence-before-evidence production tests
//! (`plan2` Task 2.18).
//!
//! Covers obligations `D6-14` and `C05-21`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::fence::{SagaKind, SagaPhase};
use sp_control::reserve::{CancelPhase, QuotaTarget, ReleaseReason, ReservationState};
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_durablefs::Domain;
use sp_model::{
    Cause, Code, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot,
    Signal, Value, hash_canonical,
};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::apply::{EntryOutcome, EntryRef};
use sp_storage::entry::{encode_batch, encode_cancel_fence};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_guard::NoGuard;
use sp_storage::fence_entry::{BarrierKind, EpochBarrier, encode_epoch_barrier};
use sp_storage::reservation::{
    CancelEvidence, CancelEvidenceError, CancelEvidenceOutcome, CancelFenceRecord, ConsumedRecord,
    evaluate_cancel_evidence,
};
use sp_storage::segment::SegmentSet;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn apply_cmd(
    state: &mut ControlState,
    seq: &mut u64,
    cmd: Command,
) -> Outcome<sp_control::command::CommandResult> {
    *seq += 1;
    let entry = ControlEntry {
        admission_seq: *seq,
        admitted_at_ns: 10_000 + (*seq as i64) * 100,
        term: 1,
        index: *seq,
        command: cmd,
    };
    apply_entry(state, &entry).0
}

fn make_batch(
    org: Id,
    project: Id,
    source: Id,
    batch_id: Id,
    res_id: Id,
    slot_no: u16,
) -> NormalizedBatch {
    let slot = RouteSlot::new(slot_no).expect("slot");
    let mut owner_key = Vec::new();
    for nonce in 0u64..100_000 {
        owner_key = format!("fence-s{slot_no}-{nonce}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Metric, &owner_key) == slot {
            break;
        }
    }
    let rec = Record {
        kind: Signal::Metric,
        owner_key,
        time_ns: 1_000,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Sample(Value::Count(1)),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    NormalizedBatch {
        org,
        project,
        source,
        producer: id(0x04, 1),
        slot,
        batch: batch_id,
        hash: hash_canonical(format!("{{\"b\":\"{batch_id}\"}}").as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

// obligation: D6-14, C05-21
#[test]
fn the_saga_reports_fencing_phase_from_control_until_all_barriers_complete() {
    let ctl = id(0xC0, 20);
    let org = id(0x01, 20);
    let project = id(0x02, 20);
    let op_id = id(0x5A, 1);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1. BeginFence across 3 target slots -> immediately enters `SagaPhase::Fencing`, bumps epoch,
    //    and pauses derived effects!
    let out = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginFence {
                operation_id: op_id,
                kind: SagaKind::Deletion,
                org,
                project: Some(project),
                source: None,
                target_slots: vec![0, 1, 2],
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let saga = state.sagas().get(op_id).expect("saga record");
    assert_eq!(saga.phase, SagaPhase::Fencing);
    assert!(
        !saga.phase.is_complete(),
        "must never report complete while Fencing"
    );
    assert!(saga.derived_effects_paused);
    assert!(
        !saga.deleted_origin_suppressed,
        "deleted-origin suppression is finalized at Step 3 CompleteFence"
    );
    assert_eq!(saga.missing_slots(), vec![0, 1, 2]);

    // 2. Attempting CompleteFence before all barriers are recorded MUST be refused Conflict
    //    and keep the reported phase at `Fencing`!
    let premature = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 2),
            issued_at_ns: 1_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Saga {
                    operation_id: op_id,
                },
                1,
            ),
            body: Body::CompleteFence {
                operation_id: op_id,
                org,
            },
        },
    );
    assert_eq!(premature.fault().map(|f| f.code()), Some(Code::Conflict));
    assert_eq!(state.sagas().phase(op_id), Some(SagaPhase::Fencing));

    // 3. Record barriers on slot 0 and slot 1: still missing slot 2 -> MUST stay `Fencing`!
    for (idx, (slot, cursor)) in [(0u16, 11u64), (1u16, 22u64)].into_iter().enumerate() {
        let ver = state.sagas().version(op_id);
        let r = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 10 + idx as u64),
                issued_at_ns: 1_200 + idx as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id,
                    },
                    ver,
                ),
                body: Body::RecordBarrier {
                    operation_id: op_id,
                    org,
                    slot,
                    barrier_index: cursor,
                },
            },
        );
        assert!(matches!(r, Outcome::Applied(_)));
        assert_eq!(state.sagas().phase(op_id), Some(SagaPhase::Fencing));
    }
    let still_premature = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 20),
            issued_at_ns: 1_500,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::CompleteFence {
                operation_id: op_id,
                org,
            },
        },
    );
    assert_eq!(
        still_premature.fault().map(|f| f.code()),
        Some(Code::Conflict)
    );
    assert_eq!(state.sagas().phase(op_id), Some(SagaPhase::Fencing));

    // 4. Record final slot 2 barrier and complete -> transitions atomically to `SagaPhase::Complete`!
    let ver = state.sagas().version(op_id);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 21),
                issued_at_ns: 1_600,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id
                    },
                    ver
                ),
                body: Body::RecordBarrier {
                    operation_id: op_id,
                    org,
                    slot: 2,
                    barrier_index: 33,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let ver = state.sagas().version(op_id);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 22),
                issued_at_ns: 1_700,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id
                    },
                    ver
                ),
                body: Body::CompleteFence {
                    operation_id: op_id,
                    org,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let done = state.sagas().get(op_id).expect("completed saga");
    assert_eq!(done.phase, SagaPhase::Complete);
    assert!(done.phase.is_complete());
    assert!(done.deleted_origin_suppressed);
    assert_eq!(done.recorded_barriers.get(&0), Some(&11));
    assert_eq!(done.recorded_barriers.get(&1), Some(&22));
    assert_eq!(done.recorded_barriers.get(&2), Some(&33));

    // 5. Sticky deletion tombstone check: a later SourcePolicyChange saga on the same `(org, project)`
    //    MUST NOT clear `tombstone = true` from `AuthorityLedger`!
    let op_pol = id(0x5A, 2);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 30),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::BeginFence {
                    operation_id: op_pol,
                    kind: SagaKind::SourcePolicyChange,
                    org,
                    project: Some(project),
                    source: None,
                    target_slots: vec![0],
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 31),
                issued_at_ns: 2_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_pol
                    },
                    1
                ),
                body: Body::RecordBarrier {
                    operation_id: op_pol,
                    org,
                    slot: 0,
                    barrier_index: 44,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 32),
                issued_at_ns: 2_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_pol
                    },
                    2
                ),
                body: Body::CompleteFence {
                    operation_id: op_pol,
                    org,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let proj_barrier = state
        .authority()
        .barriers()
        .get(&(org, Some(project)))
        .expect("project barrier");
    assert!(
        proj_barrier.tombstone,
        "later SourcePolicyChange must never clear an earlier project Deletion tombstone"
    );

    // 6. Source-scoped Deletion (`project: Some(p2), source: Some(s_revoked)`) denies ONLY
    //    `s_revoked` without closing project `p2` or sibling source `s_other`!
    let p2 = id(0x02, 202);
    let s_revoked = id(0x03, 201);
    let s_other = id(0x03, 202);
    let op_src = id(0x5A, 3);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, 40),
                issued_at_ns: 3_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::BeginFence {
                    operation_id: op_src,
                    kind: SagaKind::Deletion,
                    org,
                    project: Some(p2),
                    source: Some(s_revoked),
                    target_slots: vec![0],
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        !state
            .authority()
            .projects()
            .get(&(org, p2))
            .is_some_and(|p| p.closing),
        "source-scoped revocation must not mark the whole project closing"
    );
    let cur_epoch = state.authority().org(org).expect("org").policy_epoch;
    let revoked_res = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 41),
            issued_at_ns: 3_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA1, 41),
                org,
                project: p2,
                source: s_revoked,
                batch_id: id(0xB1, 41),
                batch_hash: [0x11; 32],
                slot: 0,
                policy_epoch: cur_epoch,
                admitted_bytes: 100,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    assert_eq!(revoked_res.fault().map(|f| f.code()), Some(Code::Forbidden));
    let sibling_res = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 42),
            issued_at_ns: 3_200,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA1, 42),
                org,
                project: p2,
                source: s_other,
                batch_id: id(0xB1, 42),
                batch_hash: [0x22; 32],
                slot: 0,
                policy_epoch: cur_epoch,
                admitted_bytes: 100,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    assert!(
        matches!(sibling_res, Outcome::Applied(_)),
        "sibling source in the same project must remain admissible: {sibling_res:?}"
    );
}

// obligation: C05-21
#[test]
fn release_needs_owner_group_evidence_from_the_committed_log_and_a_committed_fence() {
    let ctl = id(0xC0, 21);
    let group = id(0xD0, 21);
    let org = id(0x01, 21);
    let project = id(0x02, 21);
    let source = id(0x03, 21);
    let res_id = id(0xA9, 1);
    let batch_id = id(0xB9, 1);
    let batch = make_batch(org, project, source, batch_id, res_id, 2);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1. Reserve 400 bytes on slot 2.
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x21, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: res_id,
                    org,
                    project,
                    source,
                    batch_id,
                    batch_hash: *batch.hash.as_bytes(),
                    slot: 2,
                    policy_epoch: 1,
                    admitted_bytes: 400,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let org_quota = QuotaTarget::Org { org };
    assert_eq!(state.quotas().get(org_quota).expect("q").bytes_used, 400);

    let empty_consumed: BTreeMap<Id, ConsumedRecord> = BTreeMap::new();
    let empty_cancelled: BTreeMap<Id, CancelFenceRecord> = BTreeMap::new();

    // 2. Data-side evidence evaluator refuses:
    //    - missing committed fence (`NoCommittedFence`),
    //    - read_index strictly before fence_index (`ReadBeforeFence`)!
    assert_eq!(
        evaluate_cancel_evidence(
            group,
            2,
            res_id,
            5,
            &empty_consumed,
            &empty_consumed,
            &empty_cancelled,
            &[],
        ),
        Err(CancelEvidenceError::NoCommittedFence)
    );
    let mut applied_cancelled = BTreeMap::new();
    applied_cancelled.insert(
        res_id,
        CancelFenceRecord {
            reservation_id: res_id,
            fence_index: 5,
            term: 1,
        },
    );
    assert_eq!(
        evaluate_cancel_evidence(
            group,
            2,
            res_id,
            4,
            &empty_consumed,
            &empty_consumed,
            &applied_cancelled,
            &[],
        ),
        Err(CancelEvidenceError::ReadBeforeFence)
    );

    // 3. Even if applied state has NOT applied batch yet, a committed-but-unapplied batch at
    //    index 4 (`< fence_index = 5`) resolves as `BatchWon` (NOT `FenceWon`)!
    let unapplied_entries = vec![
        (4u64, 1u64, encode_batch(&batch)),
        (5u64, 1u64, encode_cancel_fence(res_id)),
    ];
    let unapplied_ev = evaluate_cancel_evidence(
        group,
        2,
        res_id,
        5,
        &empty_consumed,
        &empty_consumed,
        &empty_cancelled,
        &unapplied_entries,
    )
    .expect("linearizable evidence");
    assert_eq!(
        unapplied_ev.outcome,
        CancelEvidenceOutcome::BatchWon {
            batch_id,
            batch_index: 4,
        }
    );

    // 4. Control refuses Complete BEFORE Begin (must transition Reserved -> Cancelling -> Released/Consumed).
    let valid_fence_won = evaluate_cancel_evidence(
        group,
        2,
        res_id,
        5,
        &empty_consumed,
        &empty_consumed,
        &applied_cancelled,
        &[],
    )
    .expect("fence won evidence");
    assert_eq!(valid_fence_won.outcome, CancelEvidenceOutcome::FenceWon);

    let skip_begin = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x21, 2),
            issued_at_ns: 1_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Admission {
                    reservation_id: res_id,
                },
                1,
            ),
            body: Body::CancelReservation {
                reservation_id: res_id,
                org,
                phase: CancelPhase::Complete {
                    evidence: valid_fence_won,
                },
            },
        },
    );
    assert_eq!(skip_begin.fault().map(|f| f.code()), Some(Code::Conflict));
    assert_eq!(state.quotas().get(org_quota).expect("q").bytes_used, 400);

    // 5. Begin cancellation: keeps charge held (`bytes_used == 400`).
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x21, 3),
                issued_at_ns: 1_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: res_id,
                    },
                    1,
                ),
                body: Body::CancelReservation {
                    reservation_id: res_id,
                    org,
                    phase: CancelPhase::Begin,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(state.quotas().get(org_quota).expect("q").bytes_used, 400);

    // 6. Control refuses wrong-slot evidence, fence_index == 0, read_index < fence_index, and non-linearizable!
    for bad in [
        CancelEvidence {
            slot: 3,
            ..valid_fence_won
        },
        CancelEvidence {
            fence_index: 0,
            ..valid_fence_won
        },
        CancelEvidence {
            read_index: 4,
            ..valid_fence_won
        },
        CancelEvidence {
            linearizable: false,
            ..valid_fence_won
        },
    ] {
        let cmd_id = id(0x21, 10 + seq);
        let r = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: cmd_id,
                issued_at_ns: 1_300,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: res_id,
                    },
                    2,
                ),
                body: Body::CancelReservation {
                    reservation_id: res_id,
                    org,
                    phase: CancelPhase::Complete { evidence: bad },
                },
            },
        );
        assert_eq!(r.fault().map(|f| f.code()), Some(Code::Invalid));
        assert_eq!(state.quotas().get(org_quota).expect("q").bytes_used, 400);
    }

    // 7. Valid owner-group ReadIndex evidence at fence cursor releases the reservation and refunds quota!
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x21, 50),
                issued_at_ns: 1_500,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: res_id,
                    },
                    2,
                ),
                body: Body::CancelReservation {
                    reservation_id: res_id,
                    org,
                    phase: CancelPhase::Complete {
                        evidence: valid_fence_won,
                    },
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let rec = state.reservations().get(res_id).expect("released rec");
    assert_eq!(rec.state, ReservationState::Released);
    assert_eq!(rec.release_reason, ReleaseReason::FenceEvidence);
    assert_eq!(rec.cancel_fence_index, 5);
    assert_eq!(rec.cancel_read_index, 5);
    assert_eq!(state.quotas().get(org_quota).expect("q").bytes_used, 0);

    // Also verify snapshot-covered consumed record wins even if WAL was compacted!
    let mut snap_consumed = BTreeMap::new();
    snap_consumed.insert(
        res_id,
        ConsumedRecord {
            reservation_id: res_id,
            batch_id,
            index: 2,
            term: 1,
            admitted_bytes: 400,
            new_series_count: 0,
        },
    );
    let snap_ev = evaluate_cancel_evidence(
        group,
        2,
        res_id,
        5,
        &snap_consumed,
        &empty_consumed,
        &applied_cancelled,
        &[],
    )
    .expect("snapshot-covered batch wins");
    assert_eq!(
        snap_ev.outcome,
        CancelEvidenceOutcome::BatchWon {
            batch_id,
            batch_index: 2,
        }
    );

    // Multiple competing CancelFence entries: fence #1 at index 3, batch at index 4 (rejected
    // at apply by fence #1), fence #2 at index 6 -> earliest fence (index 3) wins (`FenceWon`)
    // both when unapplied AND when fence #1 is applied and index 4..6 are unapplied!
    let res_multi = id(0xA9, 2);
    let batch_multi = make_batch(org, project, source, id(0xB9, 2), res_multi, 2);
    let multi_unapplied = vec![
        (3u64, 1u64, encode_cancel_fence(res_multi)),
        (4u64, 1u64, encode_batch(&batch_multi)),
        (6u64, 1u64, encode_cancel_fence(res_multi)),
    ];
    let multi_ev1 = evaluate_cancel_evidence(
        group,
        2,
        res_multi,
        6,
        &empty_consumed,
        &empty_consumed,
        &empty_cancelled,
        &multi_unapplied,
    )
    .expect("competing fences unapplied");
    assert_eq!(multi_ev1.fence_index, 3);
    assert_eq!(multi_ev1.outcome, CancelEvidenceOutcome::FenceWon);

    let mut applied_f1 = BTreeMap::new();
    applied_f1.insert(
        res_multi,
        CancelFenceRecord {
            reservation_id: res_multi,
            fence_index: 3,
            term: 1,
        },
    );
    let multi_ev2 = evaluate_cancel_evidence(
        group,
        2,
        res_multi,
        6,
        &empty_consumed,
        &empty_consumed,
        &applied_f1,
        &multi_unapplied[1..],
    )
    .expect("competing fences applied+unapplied");
    assert_eq!(multi_ev2.fence_index, 3);
    assert_eq!(multi_ev2.outcome, CancelEvidenceOutcome::FenceWon);

    // Durable `MetaSide::erase` + `reclaim` + `reopen` test: verify consumed_reservations,
    // cancel_fences, slot_barriers, org_epoch DenySet parity, effect_cursor, and auto-restored
    // `enforce_reservations` ALL survive file-generation erasure with zero unknown residue!
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let g0 = group_id(slot0);
    let disk = SimDisk::new(
        DiskConfig::default(),
        Seed(2199),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    );
    let domain = Domain::open(disk, Path::new("erase-res")).expect("open domain");
    let scfg = StoreConfig {
        slot: slot0,
        group: g0,
        incarnation: 1,
        segment_bytes: 16 * 512,
        domain: "erase-res".to_owned(),
    };
    let mut opened =
        GroupStore::open(domain.disk(), &scfg, SharedCrash::none(), None).expect("open store");
    opened.meta.apply_state_mut().set_enforce_reservations(true);
    let mut core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &opened.proven,
    );
    let drive_and_apply =
        |opened: &mut Opened<SimDisk>, core: &mut WalCore, idx: u64, payload: Vec<u8>| {
            let hs = HardState {
                term: 1,
                vote: 1,
                commit: idx,
            };
            let (_, mut actions) = core
                .append(vec![
                    Input::Entry {
                        index: idx,
                        term: 1,
                        payload: payload.clone(),
                    },
                    Input::HardState(hs),
                ])
                .expect("append");
            while !actions.actions.is_empty() {
                let mut next = Actions::default();
                for a in &actions.actions {
                    let comp = opened.wal.execute(a).expect("wal exec");
                    next.actions.extend(core.on_completion(comp).actions);
                }
                actions = next;
            }
            let loc = core.log_index().locator_of(idx).expect("loc");
            opened
                .meta
                .apply(&[EntryRef {
                    index: idx,
                    term: 1,
                    locator: loc,
                    payload: Arc::new(payload),
                }])
                .expect("apply")
        };

    let r_consumed = id(0xE1, 1);
    let r_cancelled = id(0xE1, 2);
    let b_ok = make_batch(org, project, source, id(0xF1, 1), r_consumed, 0);
    assert!(matches!(
        drive_and_apply(&mut opened, &mut core, 1, encode_batch(&b_ok)).results[0].1,
        EntryOutcome::Admitted(_)
    ));
    let _ = drive_and_apply(&mut opened, &mut core, 2, encode_cancel_fence(r_cancelled));
    let org_barrier = EpochBarrier {
        operation: id(0xE2, 1),
        kind: BarrierKind::SourcePolicyChange,
        org,
        project: None,
        source: None,
        closing_epoch: 1,
    };
    let staged_barrier = drive_and_apply(
        &mut opened,
        &mut core,
        3,
        encode_epoch_barrier(&org_barrier),
    );
    // Live published DenySet must immediately reflect the org_epoch bump (matching reopened DenySet).
    assert_eq!(
        staged_barrier.deny.as_ref().and_then(|d| d.org_epoch(org)),
        Some(2)
    );
    opened
        .meta
        .persist_effect_cursor(3)
        .expect("persist effect cursor");

    // Erase to a fresh file generation (rebuilding meta.redb + rotating WAL + writing reservations.sprl).
    let pred = ErasePredicate {
        org,
        deny: None,
        expired_through_ns: Some(RETAIN_NS),
    };
    let installed = opened
        .meta
        .erase(
            &mut opened.wal,
            &opened.source,
            &SegmentSet::default(),
            HardState {
                term: 1,
                vote: 1,
                commit: 3,
            },
            3,
            &pred,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .expect("erase");
    drop(installed);
    let empty_leases = BTreeSet::new();
    let reclaimed = opened
        .meta
        .reclaim(slot0, &empty_leases, &NoGuard)
        .expect("reclaim");
    assert!(
        reclaimed.held.is_empty(),
        "reservations.sprl and erased generation files must reclaim cleanly without Unknown residue: {:?}",
        reclaimed.held
    );

    // Close and reopen WITHOUT calling `set_enforce_reservations(true)`: all 4 tables + enforcement survive!
    let Opened {
        wal,
        meta,
        source: store_src,
        serving,
        ..
    } = opened;
    drop(wal.into_disk());
    meta.close().expect("close");
    drop(store_src);
    drop(serving);
    let raw_disk = domain.into_disk().ok().expect("into_disk");
    let domain2 = Domain::open(raw_disk, Path::new("erase-res")).expect("reopen domain");
    let mut opened2 =
        GroupStore::open(domain2.disk(), &scfg, SharedCrash::none(), None).expect("reopen store");
    let mut core2 = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &opened2.proven,
    );
    assert!(opened2.meta.apply_state().enforce_reservations());
    assert!(
        opened2
            .meta
            .apply_state()
            .reservations()
            .is_consumed(&r_consumed)
    );
    assert!(
        opened2
            .meta
            .apply_state()
            .reservations()
            .is_cancelled(&r_cancelled)
    );
    assert_eq!(opened2.meta.apply_state().reservations().effect_cursor(), 3);
    assert_eq!(opened2.deny.org_epoch(org), Some(2));

    // Post-erase reuse of consumed token, cancelled token, and old-epoch batch ALL reject Forbidden!
    let mut b_reuse = make_batch(org, project, source, id(0xF1, 2), r_consumed, 0);
    b_reuse.policy_epoch = 2;
    assert!(matches!(
        drive_and_apply(&mut opened2, &mut core2, 4, encode_batch(&b_reuse)).results[0].1,
        EntryOutcome::Rejected(Cause::Forbidden)
    ));
    let mut b_canc = make_batch(org, project, source, id(0xF1, 3), r_cancelled, 0);
    b_canc.policy_epoch = 2;
    assert!(matches!(
        drive_and_apply(&mut opened2, &mut core2, 5, encode_batch(&b_canc)).results[0].1,
        EntryOutcome::Rejected(Cause::Forbidden)
    ));
    let b_old_epoch = make_batch(org, project, source, id(0xF1, 4), id(0xE1, 9), 0);
    assert!(matches!(
        drive_and_apply(&mut opened2, &mut core2, 6, encode_batch(&b_old_epoch)).results[0].1,
        EntryOutcome::Rejected(Cause::Forbidden)
    ));
}
