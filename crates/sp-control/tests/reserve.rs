//! Control reservation, quota, canonical cardinality, and PR-9 command tests (`plan2` Task 2.18).
//!
//! Covers obligations `C03-8`, `C03-9`, `P-ingest-8`, `C12-15`, `C05-21`, `D7.3-4`, and `D7.3-9`.

use std::path::Path;
use std::sync::Arc;

use sp_control::apply::apply_entry;
use sp_control::audit::AuditAction;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::fence::SagaKind;
use sp_control::reserve::{
    CancelPhase, QuotaTarget, ReservationState, canonical_series_id,
    validate_reservation_for_proposal,
};
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_durablefs::Domain;
use sp_model::{
    Cause, Code, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot,
    Signal, Value, hash_canonical,
};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::apply::{EntryOutcome, EntryRef};
use sp_storage::entry::encode_batch;
use sp_storage::reservation::CancelEvidence;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn open_store(
    disk: SimDisk,
    dir: &str,
    slot_no: u16,
) -> (Domain<SimDisk>, Opened<SimDisk>, WalCore) {
    let domain = Domain::open(disk, Path::new(dir)).expect("open domain");
    let s = RouteSlot::new(slot_no).expect("slot");
    let cfg = StoreConfig {
        slot: s,
        group: group_id(s),
        incarnation: 1,
        segment_bytes: 16 * 512,
        domain: dir.to_owned(),
    };
    let opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open group store");
    let core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &opened.proven,
    );
    (domain, opened, core)
}

fn drive_wal(opened: &mut Opened<SimDisk>, core: &mut WalCore, mut pending: Actions) {
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened.wal.execute(action).expect("wal execute");
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
}

fn append_and_apply(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    payload: Vec<u8>,
) -> EntryOutcome {
    let hs = HardState {
        term: 1,
        vote: 1,
        commit: index,
    };
    let (_, actions) = core
        .append(vec![
            Input::Entry {
                index,
                term: 1,
                payload: payload.clone(),
            },
            Input::HardState(hs),
        ])
        .expect("wal append");
    drive_wal(opened, core, actions);
    let locator = core.log_index().locator_of(index).expect("locator");
    let staged = opened
        .meta
        .apply(&[EntryRef {
            index,
            term: 1,
            locator,
            payload: Arc::new(payload),
        }])
        .expect("meta apply");
    staged.results[0].1.clone()
}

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

#[allow(clippy::too_many_arguments)]
fn make_metric_batch(
    org: Id,
    project: Id,
    source: Id,
    batch_id: Id,
    reservation_id: Id,
    policy_epoch: u64,
    series_name: &str,
    time_ns: i64,
    value: u64,
) -> NormalizedBatch {
    let owner_key = series_name.as_bytes().to_vec();
    let slot = RouteSlot::owner(&org, &project, Signal::Metric, &owner_key);
    let rec = Record {
        kind: Signal::Metric,
        owner_key,
        time_ns,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Sample(Value::Count(value)),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(reservation_id, &records);
    let hash = hash_canonical(
        format!("{{\"b\":\"{batch_id}\",\"s\":\"{series_name}\",\"t\":{time_ns}}}").as_bytes(),
    )
    .expect("hash");
    NormalizedBatch {
        org,
        project,
        source,
        producer: id(0x04, 1),
        slot,
        batch: batch_id,
        hash,
        policy_epoch,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_log_batch(
    org: Id,
    project: Id,
    source: Id,
    batch_id: Id,
    reservation_id: Id,
    policy_epoch: u64,
    field_keys: &[&str],
    time_ns: i64,
) -> NormalizedBatch {
    let slot = RouteSlot::new(0).expect("slot");
    let mut records = Vec::new();
    for (idx, fk) in field_keys.iter().enumerate() {
        let mut owner_key = Vec::new();
        for nonce in 0u64..100_000 {
            owner_key = format!("{fk}-{nonce}").into_bytes();
            if RouteSlot::owner(&org, &project, Signal::Log, &owner_key) == slot {
                break;
            }
        }
        records.push(Record {
            kind: Signal::Log,
            owner_key,
            time_ns: time_ns + idx as i64,
            admitted_ns: ADMITTED_NS,
            retain_until_ns: RETAIN_NS,
            payload: Payload::Body(b"log-line".to_vec()),
        });
    }
    let consumption = QuotaConsumption::for_records(reservation_id, &records);
    let hash = hash_canonical(format!("{{\"log\":\"{batch_id}\"}}").as_bytes()).expect("hash");
    NormalizedBatch {
        org,
        project,
        source,
        producer: id(0x04, 1),
        slot,
        batch: batch_id,
        hash,
        policy_epoch,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

// obligation: C03-8, C03-9
#[test]
fn a_token_that_is_unknown_stale_mismatched_or_consumed_refuses_admission_before_any_proposal() {
    let ctl = id(0xC0, 1);
    let org = id(0x01, 1);
    let project = id(0x02, 1);
    let source = id(0x03, 1);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let res_id = id(0xA1, 1);
    let batch_id = id(0xB1, 1);
    let sid1 = canonical_series_id(org, project, b"http_requests_total:host=h1");
    let batch = make_metric_batch(org, project, source, batch_id, res_id, 1, "s1", 10_000, 1);

    // 1. Unknown token -> NotFound before proposal.
    let err = validate_reservation_for_proposal(&state, 1, &batch, &[sid1]).unwrap_err();
    assert!(!err.retryable());
    assert_eq!(err.code(), Code::NotFound);

    // Reserve the batch at epoch 1.
    let out = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 1),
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
                slot: batch.slot.get(),
                policy_epoch: 1,
                admitted_bytes: batch.consumption.admitted_bytes,
                new_canonical_series_ids: vec![sid1],
                new_fields_count: 0,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let commit_idx = state.applied_index();

    // 2. Missing / behind control ReadIndex -> ReadBehind (Stale) before proposal.
    assert_eq!(
        validate_reservation_for_proposal(&state, 0, &batch, &[sid1])
            .unwrap_err()
            .code(),
        Code::Stale
    );
    assert_eq!(
        validate_reservation_for_proposal(&state, commit_idx - 1, &batch, &[sid1])
            .unwrap_err()
            .code(),
        Code::Stale
    );

    // 3. Valid exact match under fresh ReadIndex succeeds.
    let rec = validate_reservation_for_proposal(&state, commit_idx, &batch, &[sid1])
        .expect("matching token under fresh ReadIndex");
    assert_eq!(rec.reservation_id, res_id);

    // 4. Every mismatched bound field refuses with Conflict before proposal.
    let mut bad_hash = batch.clone();
    bad_hash.hash = hash_canonical(b"{\"different\":1}").expect("hash");
    assert_eq!(
        validate_reservation_for_proposal(&state, commit_idx, &bad_hash, &[sid1])
            .unwrap_err()
            .code(),
        Code::Conflict
    );

    let mut bad_slot = batch.clone();
    bad_slot.slot = RouteSlot::new((batch.slot.get() + 1) % 64).expect("slot");
    assert_eq!(
        validate_reservation_for_proposal(&state, commit_idx, &bad_slot, &[sid1])
            .unwrap_err()
            .code(),
        Code::Conflict
    );

    let mut bad_bytes = batch.clone();
    bad_bytes.consumption.admitted_bytes += 1;
    assert_eq!(
        validate_reservation_for_proposal(&state, commit_idx, &bad_bytes, &[sid1])
            .unwrap_err()
            .code(),
        Code::Conflict
    );

    let sid_other = canonical_series_id(org, project, b"other_metric:host=h1");
    assert_eq!(
        validate_reservation_for_proposal(&state, commit_idx, &batch, &[sid_other])
            .unwrap_err()
            .code(),
        Code::Conflict
    );

    // 5. Stale epoch (after org policy epoch advances to 2) -> Forbidden before proposal.
    let mut state_stale = state.clone();
    let mut seq_stale = seq;
    let out = apply_cmd(
        &mut state_stale,
        &mut seq_stale,
        Command {
            id: id(0x10, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AdvancePolicyEpoch { org, new_epoch: 2 },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    let err_stale = validate_reservation_for_proposal(
        &state_stale,
        state_stale.applied_index(),
        &batch,
        &[sid1],
    )
    .unwrap_err();
    assert!(!err_stale.retryable());
    assert_eq!(err_stale.code(), Code::Forbidden);

    // 6. Closing project -> Forbidden before proposal.
    let mut state_closing = state.clone();
    let mut seq_closing = seq;
    let _ = apply_cmd(
        &mut state_closing,
        &mut seq_closing,
        Command {
            id: id(0x10, 3),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::SetClosingProject {
                org,
                project,
                closing: true,
            },
        },
    );
    assert_eq!(
        validate_reservation_for_proposal(
            &state_closing,
            state_closing.applied_index(),
            &batch,
            &[sid1]
        )
        .unwrap_err()
        .code(),
        Code::Forbidden
    );

    // 7. Consumed token (after FinalizeAdmission) -> Forbidden before proposal.
    let out = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x10, 4),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::FinalizeAdmission {
                group: id(0xD0, 1),
                slot: batch.slot.get(),
                index: 1,
                reservation_id: res_id,
                batch_id,
                org,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(
        state.reservations().get(res_id).expect("res").state,
        ReservationState::Consumed
    );
    let err_consumed =
        validate_reservation_for_proposal(&state, state.applied_index(), &batch, &[sid1])
            .unwrap_err();
    assert!(!err_consumed.retryable());
    assert_eq!(err_consumed.code(), Code::Forbidden);
}

// obligation: P-ingest-8, C03-8
#[test]
fn a_reservation_charges_organization_project_source_bytes_and_canonical_series_before_the_proposal()
 {
    let ctl = id(0xC0, 2);
    let org = id(0x01, 2);
    let project = id(0x02, 2);
    let source = id(0x03, 2);
    let principal = id(0x09, 1);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Configure explicit quotas at org, project, and source levels.
    for (i, (target, byte_cap, series_cap, field_cap)) in [
        (QuotaTarget::Org { org }, 10_000u64, 5u64, 10u64),
        (QuotaTarget::Project { org, project }, 2_000, 3, 10),
        (
            QuotaTarget::Source {
                org,
                project,
                source,
            },
            1_200,
            3,
            10,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let out = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x20, i as u64 + 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Quota { target }, 0),
                body: Body::SetQuota {
                    target,
                    byte_cap,
                    series_cap,
                    field_cap,
                    principal,
                    audit_id: id(0x21, i as u64 + 1),
                    request_id: id(0x22, i as u64 + 1),
                    reason: "init-quota".to_owned(),
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }

    let s1 = canonical_series_id(org, project, b"cpu_usage:host=a");
    let s2 = canonical_series_id(org, project, b"cpu_usage:host=b");
    let res1 = id(0xA2, 1);
    let out = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x20, 10),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: res1,
                org,
                project,
                source,
                batch_id: id(0xB2, 1),
                batch_hash: [0x11; 32],
                slot: 3,
                policy_epoch: 1,
                admitted_bytes: 1_000,
                new_canonical_series_ids: vec![s1, s2],
                new_fields_count: 2,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Before ANY data-group proposal has occurred, all three quota scopes are charged!
    for target in [
        QuotaTarget::Org { org },
        QuotaTarget::Project { org, project },
        QuotaTarget::Source {
            org,
            project,
            source,
        },
    ] {
        let q = state.quotas().get(target).expect("quota record");
        assert_eq!(q.bytes_used, 1_000, "bytes charged on {target:?}");
        assert_eq!(q.series_used, 2, "canonical series charged on {target:?}");
        assert_eq!(q.fields_used, 2, "fields charged on {target:?}");
    }

    // Next reservation exceeds source byte_cap (1_000 + 300 > 1_200): rejected atomically,
    // leaving org, project, and source charges completely untouched.
    let s3 = canonical_series_id(org, project, b"cpu_usage:host=c");
    let out_over = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x20, 11),
            issued_at_ns: 2_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA2, 2),
                org,
                project,
                source,
                batch_id: id(0xB2, 2),
                batch_hash: [0x22; 32],
                slot: 3,
                policy_epoch: 1,
                admitted_bytes: 300,
                new_canonical_series_ids: vec![s3],
                new_fields_count: 1,
            },
        },
    );
    assert_eq!(out_over.fault().map(|f| f.code()), Some(Code::Quota));
    assert!(state.reservations().get(id(0xA2, 2)).is_none());
    assert!(!state.series().contains(org, project, s3));
    for target in [
        QuotaTarget::Org { org },
        QuotaTarget::Project { org, project },
        QuotaTarget::Source {
            org,
            project,
            source,
        },
    ] {
        let q = state.quotas().get(target).expect("quota record");
        assert_eq!(q.bytes_used, 1_000);
        assert_eq!(q.series_used, 2);
        assert_eq!(q.fields_used, 2);
    }
}

// obligation: C03-8, C03-9
#[test]
fn a_reservation_is_consumed_exactly_once_with_its_batch_under_duplicate_proposals() {
    let org = id(0x01, 3);
    let project = id(0x02, 3);
    let source = id(0x03, 3);
    let res1 = id(0xA3, 1);
    let batch1 = make_metric_batch(
        org,
        project,
        source,
        id(0xB3, 1),
        res1,
        1,
        "metric.a",
        10_000,
        42,
    );
    // Different batch trying to smuggle the ALREADY-CONSUMED reservation `res1`.
    let batch2_reuse = make_metric_batch(
        org,
        project,
        source,
        id(0xB3, 2),
        res1,
        1,
        "metric.b",
        20_000,
        99,
    );

    let (domain, mut opened, mut core) = open_store(sim_disk(301), "g1", batch1.slot.get());
    opened.meta.apply_state_mut().set_enforce_reservations(true);

    let p1 = encode_batch(&batch1);
    let p2 = encode_batch(&batch2_reuse);

    let o1 = append_and_apply(&mut opened, &mut core, 1, p1.clone());
    let o2 = append_and_apply(&mut opened, &mut core, 2, p1);
    let o3 = append_and_apply(&mut opened, &mut core, 3, p2);

    // Index 1: Admitted; Index 2 (duplicate proposal): returns SAME original receipt!
    let r1 = match o1 {
        EntryOutcome::Admitted(r) => r,
        other => panic!("expected Admitted for first batch, got {other:?}"),
    };
    let r2 = match o2 {
        EntryOutcome::Admitted(r) => r,
        other => panic!("expected Admitted(same receipt) for duplicate proposal, got {other:?}"),
    };
    assert_eq!(r1, r2, "duplicate proposal must return original receipt");

    // Index 3 (different batch reusing consumed reservation): Rejected(Forbidden)!
    assert!(
        matches!(o3, EntryOutcome::Rejected(Cause::Forbidden)),
        "reused reservation on a different batch must be rejected Forbidden, got {o3:?}"
    );

    // Exactly ONE consumption effect recorded for res1!
    let effects = opened.meta.apply_state().reservations().effects_above(0);
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].index, 1);
    assert_eq!(effects[0].reservation_id, res1);
    assert_eq!(effects[0].batch_id, batch1.batch);

    // Close and reopen from disk: consumed reservation MUST survive restart and still reject reuse!
    let Opened {
        wal,
        meta,
        source: store_source,
        serving,
        ..
    } = opened;
    drop(wal.into_disk());
    meta.close().expect("meta close");
    drop(store_source);
    drop(serving);
    let disk = domain.into_disk().ok().expect("into_disk");
    let (_domain2, mut opened2, mut core2) = open_store(disk, "g1", batch1.slot.get());
    assert!(
        opened2.meta.apply_state().enforce_reservations(),
        "enforce_reservations must auto-restore across restart once consumed tokens exist"
    );
    assert!(
        opened2.meta.apply_state().reservations().is_consumed(&res1),
        "consumed reservation must persist in redb across restart"
    );

    let batch3 = make_metric_batch(
        org,
        project,
        source,
        id(0xB3, 3),
        res1,
        1,
        "metric.c",
        30_000,
        7,
    );
    let o4 = append_and_apply(&mut opened2, &mut core2, 4, encode_batch(&batch3));
    assert!(
        matches!(o4, EntryOutcome::Rejected(Cause::Forbidden)),
        "reused reservation must STILL be rejected after restart"
    );
}

// obligation: C12-15
#[test]
fn cardinality_is_canonical_per_project_not_per_producer() {
    let ctl = id(0xC0, 4);
    let org = id(0x01, 4);
    let project_a = id(0x02, 41);
    let project_b = id(0x02, 42);
    let producer_1 = id(0x03, 41);
    let producer_2 = id(0x03, 42);
    let principal = id(0x09, 4);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Set project_a series_cap = 3.
    let target_proj_a = QuotaTarget::Project {
        org,
        project: project_a,
    };
    let out = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x40, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Quota {
                    target: target_proj_a,
                },
                0,
            ),
            body: Body::SetQuota {
                target: target_proj_a,
                byte_cap: 1_000_000,
                series_cap: 3,
                field_cap: 100,
                principal,
                audit_id: id(0x41, 1),
                request_id: id(0x42, 1),
                reason: "proj-series-cap".to_owned(),
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));

    // Same metric owner key in the same project -> identical canonical series ID independent of producer!
    let s1_a = canonical_series_id(org, project_a, b"req_latency:env=prod,region=eu");
    let s1_b = canonical_series_id(org, project_a, b"req_latency:env=prod,region=eu");
    assert_eq!(s1_a, s1_b);
    let s2 = canonical_series_id(org, project_a, b"req_latency:env=prod,region=us");
    let s3 = canonical_series_id(org, project_a, b"req_latency:env=stage,region=eu");
    let s4 = canonical_series_id(org, project_a, b"req_latency:env=dev,region=eu");
    let s1_proj_b = canonical_series_id(org, project_b, b"req_latency:env=prod,region=eu");
    assert_ne!(s1_a, s1_proj_b);

    // Producer 1 admits [s1_a, s2] -> charges 2 canonical series on project_a.
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x40, 2),
                issued_at_ns: 1_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA4, 1),
                    org,
                    project: project_a,
                    source: producer_1,
                    batch_id: id(0xB4, 1),
                    batch_hash: [1; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![s1_a, s2],
                    new_fields_count: 0,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(state.series().project_cardinality(org, project_a), 2);
    assert_eq!(state.quotas().get(target_proj_a).expect("q").series_used, 2);

    // Producer 2 admits [s1_b, s2] (identical canonical series!) -> ZERO new series charged,
    // AND pre-proposal validation MUST accept Producer 2's batch carrying [s1_b, s2]!
    let mut b_prod2 = make_metric_batch(
        org,
        project_a,
        producer_2,
        id(0xB4, 2),
        id(0xA4, 2),
        1,
        "req_latency:env=prod,region=eu",
        10_000,
        1,
    );
    b_prod2.slot = RouteSlot::new(0).expect("slot 0");
    b_prod2.consumption.admitted_bytes = 100;
    b_prod2.consumption.new_series_count = 2;
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x40, 3),
                issued_at_ns: 1_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA4, 2),
                    org,
                    project: project_a,
                    source: producer_2,
                    batch_id: b_prod2.batch,
                    batch_hash: *b_prod2.hash.as_bytes(),
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![s1_b, s2],
                    new_fields_count: 0,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    validate_reservation_for_proposal(&state, state.applied_index(), &b_prod2, &[s1_b, s2])
        .expect("producer 2 deduplicated canonical series must pass pre-proposal validation");
    assert_eq!(
        state
            .reservations()
            .get(id(0xA4, 2))
            .expect("r2")
            .charged_series,
        0,
        "already-present canonical series from another producer must not double-charge"
    );
    assert_eq!(state.series().project_cardinality(org, project_a), 2);
    assert_eq!(state.quotas().get(target_proj_a).expect("q").series_used, 2);

    // If Producer 1's unfinalized reservation (id(0xA4, 1)) cancels via FenceWon while Producer 2
    // also referenced [s1, s2], cancelling R1 MUST NOT erase [s1, s2] or undercount `series_used`!
    let mut state_cancel_shared = state.clone();
    let mut seq_cs = seq;
    assert!(matches!(
        apply_cmd(
            &mut state_cancel_shared,
            &mut seq_cs,
            Command {
                id: id(0x40, 90),
                issued_at_ns: 1_250,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: id(0xA4, 1)
                    },
                    1
                ),
                body: Body::CancelReservation {
                    reservation_id: id(0xA4, 1),
                    org,
                    phase: CancelPhase::Begin,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_cmd(
            &mut state_cancel_shared,
            &mut seq_cs,
            Command {
                id: id(0x40, 91),
                issued_at_ns: 1_260,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: id(0xA4, 1)
                    },
                    2
                ),
                body: Body::CancelReservation {
                    reservation_id: id(0xA4, 1),
                    org,
                    phase: CancelPhase::Complete {
                        evidence: CancelEvidence {
                            reservation_id: id(0xA4, 1),
                            group: id(0xD4, 1),
                            slot: 0,
                            fence_index: 3,
                            read_index: 3,
                            outcome: sp_storage::reservation::CancelEvidenceOutcome::FenceWon,
                            linearizable: true,
                        },
                    },
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(state_cancel_shared.series().contains(org, project_a, s1_a));
    assert!(state_cancel_shared.series().contains(org, project_a, s2));
    assert_eq!(
        state_cancel_shared
            .quotas()
            .get(target_proj_a)
            .expect("q")
            .series_used,
        2,
        "cancelling R1 must not drop canonical series still referenced by R2"
    );

    // Producer 2 admits [s2, s3] -> only s3 is newly charged (total = 3, right at cap).
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x40, 4),
                issued_at_ns: 1_300,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA4, 3),
                    org,
                    project: project_a,
                    source: producer_2,
                    batch_id: id(0xB4, 3),
                    batch_hash: [3; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![s2, s3],
                    new_fields_count: 0,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(
        state
            .reservations()
            .get(id(0xA4, 3))
            .expect("r3")
            .charged_series,
        1
    );
    assert_eq!(state.series().project_cardinality(org, project_a), 3);

    // Producer 1 admits [s4] -> exceeds project_a cap (3 + 1 > 3) -> QuotaExceeded!
    let over = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x40, 5),
            issued_at_ns: 1_400,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA4, 4),
                org,
                project: project_a,
                source: producer_1,
                batch_id: id(0xB4, 4),
                batch_hash: [4; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 100,
                new_canonical_series_ids: vec![s4],
                new_fields_count: 0,
            },
        },
    );
    assert_eq!(over.fault().map(|f| f.code()), Some(Code::Quota));

    // Project_b has its own separate canonical namespace!
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x40, 6),
                issued_at_ns: 1_500,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA4, 5),
                    org,
                    project: project_b,
                    source: producer_1,
                    batch_id: id(0xB4, 5),
                    batch_hash: [5; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![s1_a],
                    new_fields_count: 0,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(state.series().project_cardinality(org, project_b), 1);
}

// obligation: D7.3-4, D7.3-9
#[test]
fn new_series_above_the_cap_are_rejected_before_the_ack_and_no_index_grows_unbounded() {
    let ctl = id(0xC0, 5);
    let org = id(0x01, 5);
    let project = id(0x02, 5);
    let source = id(0x03, 5);
    let principal = id(0x09, 5);

    // Part A: Control-side deterministic series & field cap enforcement (no unbounded growth).
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;
    let target = QuotaTarget::Project { org, project };
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x50, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Quota { target }, 0),
                body: Body::SetQuota {
                    target,
                    byte_cap: 10_000_000,
                    series_cap: 2,
                    field_cap: 3,
                    principal,
                    audit_id: id(0x51, 1),
                    request_id: id(0x52, 1),
                    reason: "bounded-caps".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    let s1 = canonical_series_id(org, project, b"m:k=1");
    let s2 = canonical_series_id(org, project, b"m:k=2");
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x50, 2),
                issued_at_ns: 1_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA5, 1),
                    org,
                    project,
                    source,
                    batch_id: id(0xB5, 1),
                    batch_hash: [1; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![s1, s2],
                    new_fields_count: 3,
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Attempt 100 excess new series and excess fields -> every single one rejected before ACK,
    // and ProjectSeriesLedger stays strictly bounded at 2!
    for i in 3..=102u64 {
        let sx = canonical_series_id(org, project, format!("m:k={i}").as_bytes());
        let r = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x50, i + 10),
                issued_at_ns: 1_100 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA5, i),
                    org,
                    project,
                    source,
                    batch_id: id(0xB5, i),
                    batch_hash: [2; 32],
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![sx],
                    new_fields_count: 0,
                },
            },
        );
        assert_eq!(r.fault().map(|f| f.code()), Some(Code::Quota));
    }
    let field_over = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x50, 999),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA5, 999),
                org,
                project,
                source,
                batch_id: id(0xB5, 999),
                batch_hash: [3; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 100,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 1,
            },
        },
    );
    assert_eq!(field_over.fault().map(|f| f.code()), Some(Code::Quota));
    assert_eq!(state.series().project_cardinality(org, project), 2);

    // Part B: Data-side ordered apply caps (series_cap = 2, field_cap = 5) reject excess before ACK!
    let (_domain, mut opened, mut core) = open_store(sim_disk(501), "g5", 0);
    opened
        .meta
        .apply_state_mut()
        .set_project_caps(org, project, Some(2), Some(5));

    let b1 = make_metric_batch(
        org,
        project,
        source,
        id(0xC5, 1),
        id(0xE5, 1),
        1,
        "s1",
        10,
        1,
    );
    let b2 = make_metric_batch(
        org,
        project,
        source,
        id(0xC5, 2),
        id(0xE5, 2),
        1,
        "s2",
        20,
        2,
    );
    let b3_over = make_metric_batch(
        org,
        project,
        source,
        id(0xC5, 3),
        id(0xE5, 3),
        1,
        "s3",
        30,
        3,
    );
    let b4_existing = make_metric_batch(
        org,
        project,
        source,
        id(0xC5, 4),
        id(0xE5, 4),
        1,
        "s1",
        40,
        4,
    );
    let l1 = make_log_batch(
        org,
        project,
        source,
        id(0xC5, 5),
        id(0xE5, 5),
        1,
        &["f1", "f2", "f3"],
        50,
    );
    let l2_over = make_log_batch(
        org,
        project,
        source,
        id(0xC5, 6),
        id(0xE5, 6),
        1,
        &["f4"],
        60,
    );

    let outcomes: Vec<EntryOutcome> = [&b1, &b2, &b3_over, &b4_existing, &l1, &l2_over]
        .iter()
        .enumerate()
        .map(|(i, b)| append_and_apply(&mut opened, &mut core, i as u64 + 1, encode_batch(b)))
        .collect();
    assert!(matches!(outcomes[0], EntryOutcome::Admitted(_)));
    assert!(matches!(outcomes[1], EntryOutcome::Admitted(_)));
    assert!(
        matches!(&outcomes[2], EntryOutcome::Rejected(Cause::Forbidden)),
        "3rd series above cap 2 must be rejected before ACK, got {:?}",
        outcomes[2]
    );
    assert!(
        matches!(outcomes[3], EntryOutcome::Admitted(_)),
        "existing series must still accept samples at cap"
    );
    assert!(matches!(outcomes[4], EntryOutcome::Admitted(_)));
    assert!(
        matches!(&outcomes[5], EntryOutcome::Rejected(Cause::Forbidden)),
        "6th field above cap 5 must be rejected before ACK, got {:?}",
        outcomes[5]
    );
    assert_eq!(
        opened.meta.apply_state().project_series_count(org, project),
        2
    );
    assert_eq!(
        opened.meta.apply_state().project_field_count(org, project),
        5
    );
}

// obligation: C05-21
#[test]
fn quota_and_barrier_commands_enforce_pr9_closed_scopes_idempotency_and_preconditions() {
    let ctl = id(0xC0, 6);
    let org = id(0x01, 6);
    let other_org = id(0x01, 99);
    let principal = id(0x09, 6);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1. SetQuota: wrong scope -> Invalid; wrong precondition -> Conflict; valid -> Applied + Audit!
    let target = QuotaTarget::Org { org };
    let bad_scope = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x60, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: other_org },
            precondition: Precondition::Version(RecordKey::Quota { target }, 0),
            body: Body::SetQuota {
                target,
                byte_cap: 5000,
                series_cap: 10,
                field_cap: 10,
                principal,
                audit_id: id(0x61, 1),
                request_id: id(0x62, 1),
                reason: "wrong-scope".to_owned(),
            },
        },
    );
    assert_eq!(bad_scope.fault().map(|f| f.code()), Some(Code::Forbidden));

    let bad_pre = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x60, 2),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(RecordKey::Quota { target }, 9),
            body: Body::SetQuota {
                target,
                byte_cap: 5000,
                series_cap: 10,
                field_cap: 10,
                principal,
                audit_id: id(0x61, 2),
                request_id: id(0x62, 2),
                reason: "stale-ver".to_owned(),
            },
        },
    );
    assert_eq!(bad_pre.fault().map(|f| f.code()), Some(Code::Conflict));

    let set_cmd = Command {
        id: id(0x60, 3),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::Version(RecordKey::Quota { target }, 0),
        body: Body::SetQuota {
            target,
            byte_cap: 5000,
            series_cap: 10,
            field_cap: 10,
            principal,
            audit_id: id(0x61, 3),
            request_id: id(0x62, 3),
            reason: "set-org-quota".to_owned(),
        },
    };
    let ok = apply_cmd(&mut state, &mut seq, set_cmd.clone());
    assert!(matches!(ok, Outcome::Applied(_)));
    assert_eq!(
        state.audits().get(1).expect("audit").action,
        AuditAction::QuotaChange
    );

    // Exact command-ID retry is idempotent and does NOT emit a second audit record!
    let retry_entry = ControlEntry {
        admission_seq: 3,
        admitted_at_ns: 2_000,
        term: 1,
        index: seq + 1,
        command: set_cmd,
    };
    let (retry_out, _, _) = apply_entry(&mut state, &retry_entry);
    assert_eq!(retry_out, ok);
    assert_eq!(state.audits().iter().count(), 1);

    // 2. RecordBarrier: requires matching OrgScoped + valid saga per-object precondition.
    let op_id = id(0x63, 1);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x60, 4),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::BeginFence {
                    operation_id: op_id,
                    kind: SagaKind::SourcePolicyChange,
                    org,
                    project: None,
                    source: None,
                    target_slots: vec![0, 1],
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let rb_bad_scope = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x60, 5),
            issued_at_ns: 2_100,
            scope: CommandScope::InstanceAdmin,
            precondition: Precondition::Version(
                RecordKey::Saga {
                    operation_id: op_id,
                },
                1,
            ),
            body: Body::RecordBarrier {
                operation_id: op_id,
                org,
                slot: 0,
                barrier_index: 7,
            },
        },
    );
    assert_eq!(
        rb_bad_scope.fault().map(|f| f.code()),
        Some(Code::Forbidden)
    );
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x60, 6),
                issued_at_ns: 2_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id
                    },
                    1
                ),
                body: Body::RecordBarrier {
                    operation_id: op_id,
                    org,
                    slot: 0,
                    barrier_index: 7,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let rb_stale = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x60, 7),
            issued_at_ns: 2_300,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Saga {
                    operation_id: op_id,
                },
                1,
            ),
            body: Body::RecordBarrier {
                operation_id: op_id,
                org,
                slot: 1,
                barrier_index: 8,
            },
        },
    );
    assert_eq!(rb_stale.fault().map(|f| f.code()), Some(Code::Conflict));

    // 3. CancelReservation: closed OrgScoped, per-object precondition, rejects non-linearizable evidence.
    let res_id = id(0x64, 1);
    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x60, 8),
                issued_at_ns: 2_400,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: res_id,
                    org,
                    project: id(0x02, 6),
                    source: id(0x03, 6),
                    batch_id: id(0xB6, 1),
                    batch_hash: [0x55; 32],
                    slot: 0,
                    policy_epoch: 2,
                    admitted_bytes: 100,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let bad_cancel_scope = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x60, 9),
            issued_at_ns: 2_500,
            scope: CommandScope::ClusterLayout,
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
        },
    );
    assert_eq!(
        bad_cancel_scope.fault().map(|f| f.code()),
        Some(Code::Forbidden)
    );

    assert!(matches!(
        apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x60, 10),
                issued_at_ns: 2_600,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: res_id
                    },
                    1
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

    let follower_ev = CancelEvidence {
        reservation_id: res_id,
        group: id(0xD6, 1),
        slot: 0,
        fence_index: 5,
        read_index: 5,
        outcome: sp_storage::reservation::CancelEvidenceOutcome::FenceWon,
        linearizable: false,
    };
    let bad_ev = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x60, 11),
            issued_at_ns: 2_700,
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
                    evidence: follower_ev,
                },
            },
        },
    );
    assert_eq!(bad_ev.fault().map(|f| f.code()), Some(Code::Invalid));
    assert_eq!(
        state.reservations().get(res_id).expect("res").state,
        ReservationState::Cancelling,
        "charge must remain held after rejected non-linearizable evidence"
    );
}
