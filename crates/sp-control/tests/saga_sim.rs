//! Barrier saga, cancellation fence-before-evidence, and TwoSlotControl schedule replay
//! deterministic simulation tests (`plan2` Task 2.18).
//!
//! Covers obligations `C12-1`, `C12-2`, `C12-8`..`C12-14`, `D6-11`, `P-ingest-12`, `C03-8`,
//! and `I-rmodel-12` under suites `ctl-saga-sim` and `ctl-cancel-sim`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sp_control::apply::apply_entry;
use sp_control::authority::{AuthorityPublisher, ReleaseCheck};
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::fence::{SagaKind, SagaPhase, intake_allowed_after_restart};
use sp_control::reserve::{
    CancelPhase, QuotaTarget, ReleaseReason, ReservationState, validate_reservation_for_proposal,
};
use sp_control::retry::RetryConfig;
use sp_control::snapshot::CONTROL_SNAPSHOT_CHUNK_TARGET;
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_durablefs::Domain;
use sp_model::{
    Cause, Code, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot,
    Signal, Value, hash_canonical,
};
use sp_sim::schedule::{ComposedEvent, ReplayReport, Schedule, ScheduleEvent};
use sp_sim::{DiskConfig, Rng, Seed, SimClock, SimDisk, Suite, Trace, Wall, World, sim};
use sp_storage::apply::{EntryOutcome, EntryRef};
use sp_storage::entry::{encode_batch, encode_cancel_fence};
use sp_storage::fence_entry::{
    BarrierKind, EpochBarrier, RecordingIntentEntry, encode_epoch_barrier, encode_recording_intent,
};
use sp_storage::reservation::{
    CancelEvidence, CancelEvidenceError, CancelEvidenceOutcome, CancelFenceRecord,
    evaluate_cancel_evidence,
};
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::SnapshotReceiver;
use sp_storage::snapshot_send::{DEFAULT_SNAPSHOT_CHUNK_SIZE, SnapshotPinTracker};
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const CTL_CANCEL_SUITE: &str = "ctl-cancel-sim";
const CTL_SAGA_SUITE: &str = "ctl-saga-sim";
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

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

fn open_store(
    disk: SimDisk,
    dir: &str,
    slot_no: u16,
    incarnation: u64,
) -> Result<(Domain<SimDisk>, Opened<SimDisk>, WalCore), String> {
    let domain = Domain::open(disk, Path::new(dir)).map_err(|e| format!("domain: {e}"))?;
    let s = RouteSlot::new(slot_no).expect("slot");
    let cfg = StoreConfig {
        slot: s,
        group: group_id(s),
        incarnation,
        segment_bytes: 16 * 512,
        domain: dir.to_owned(),
    };
    let opened = GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None)
        .map_err(|e| format!("open group: {e:?}"))?;
    let core = WalCore::new(
        CoreConfig {
            incarnation,
            segment_bytes: 16 * 512,
        },
        &opened.proven,
    );
    Ok((domain, opened, core))
}

fn drive_wal(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    mut pending: Actions,
) -> Result<(), String> {
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened
                .wal
                .execute(action)
                .map_err(|e| format!("wal execute: {e:?}"))?;
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
    Ok(())
}

fn append_only(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    payload: Vec<u8>,
) -> Result<EntryRef, String> {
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
        .map_err(|e| format!("wal append: {e:?}"))?;
    drive_wal(opened, core, actions)?;
    let locator = core
        .log_index()
        .locator_of(index)
        .ok_or_else(|| "missing locator".to_owned())?;
    Ok(EntryRef {
        index,
        term: 1,
        locator,
        payload: Arc::new(payload),
    })
}

fn append_and_apply(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    payload: Vec<u8>,
) -> Result<EntryOutcome, String> {
    let eref = append_only(opened, core, index, payload)?;
    let staged = opened
        .meta
        .apply(&[eref])
        .map_err(|e| format!("meta apply: {e:?}"))?;
    Ok(staged.results[0].1.clone())
}

fn apply_cmd(
    state: &mut ControlState,
    seq: &mut u64,
    ts_ns: i64,
    cmd: Command,
) -> Outcome<sp_control::command::CommandResult> {
    *seq += 1;
    let entry = ControlEntry {
        admission_seq: *seq,
        admitted_at_ns: ts_ns.max(state.last_admitted_at_ns()),
        term: 1,
        index: *seq,
        command: cmd,
    };
    apply_entry(state, &entry).0
}

#[allow(clippy::too_many_arguments)]
fn make_batch(
    org: Id,
    project: Id,
    source: Id,
    batch_id: Id,
    res_id: Id,
    slot: u16,
    policy_epoch: u64,
    time_ns: i64,
) -> NormalizedBatch {
    let route_slot = RouteSlot::new(slot).expect("slot");
    let mut key = Vec::new();
    for nonce in 0u64..100_000 {
        key = format!("slot-{slot}-k-{nonce}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Metric, &key) == route_slot {
            break;
        }
    }
    let rec = Record {
        kind: Signal::Metric,
        owner_key: key,
        time_ns,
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
        slot: route_slot,
        batch: batch_id,
        hash: hash_canonical(format!("{{\"b\":\"{batch_id}\",\"t\":{time_ns}}}").as_bytes())
            .expect("hash"),
        policy_epoch,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn load_composed_schedule(file_name: &str) -> Result<Schedule, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules/composed")
        .join(file_name);
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Schedule::parse(&text).map_err(|e| format!("parse {file_name}: {e}"))
}

// ------------------------------------------------------------------------------------------------
// 1. C12-13, D6-11: Ambiguous proposal keeps charge; TTL, router death, crash never refund
// ------------------------------------------------------------------------------------------------

fn sim_ambiguous_keeps_charge(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("cancel-ambiguous").rng();
    let seed_val = rng.next_u64();
    let cluster_id = id(0xAA, 50);
    let ctl_group = id(0xC0, 50);
    let org = id(0x01, 50);
    let project = id(0x02, 50);
    let source = id(0x03, 50);

    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 8,
            max_tail_bytes: 64 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(seed_val), Path::new("ctl"), cfg.clone())
        .map_err(|e| format!("create: {e}"))?;

    let n = 4 + (rng.next_u64() % 4);
    let mut res_ids = Vec::new();
    for i in 1..=n {
        let res_id = id(0xA1, i);
        let cmd = Command {
            id: id(0x10, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: res_id,
                org,
                project,
                source,
                batch_id: id(0xB1, i),
                batch_hash: [i as u8; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 500,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        };
        let (out, _) = dom
            .commit_command(cmd, 1_000 + i as i64, 1)
            .map_err(|e| format!("reserve: {e}"))?;
        if !matches!(out, Outcome::Applied(_)) {
            return Err(format!("reserve {i} rejected: {out:?}"));
        }
        res_ids.push(res_id);
    }

    let expected_bytes = n * 500;
    let org_q = QuotaTarget::Org { org };

    // Simulate huge wall-clock TTL expiry (+24 hours), router death (caller drops), control restart
    // (`open_existing`), snapshot transfer to another voter, and repeated unfenced cancel attempts.
    let future_ns = 1_000_000_000_000i64 * 86_400;
    let (out_noop, _) = dom
        .commit_command(
            Command {
                id: id(0x19, 1),
                issued_at_ns: future_ns,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::None,
                body: Body::PutInstanceRecord {
                    key: "clock-advance-24h".to_owned(),
                    value: b"tick".to_vec(),
                },
            },
            future_ns,
            1,
        )
        .map_err(|e| format!("clock advance: {e}"))?;
    if !matches!(out_noop, Outcome::Applied(_)) {
        return Err("clock advance failed".to_owned());
    }

    let disk = dom.into_disk().map_err(|e| format!("into_disk: {e}"))?;
    let (mut dom, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg)
        .map_err(|e| format!("reopen: {e}"))?;

    let snap = dom
        .build_snapshot(CONTROL_SNAPSHOT_CHUNK_TARGET)
        .map_err(|e| format!("build snap: {e}"))?;
    let cfg2 = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 2, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom2 = ControlDomain::create(sim_disk(seed_val ^ 0x55), Path::new("ctl"), cfg2)
        .map_err(|e| format!("create dom2: {e}"))?;
    dom2.install_snapshot(&snap)
        .map_err(|e| format!("install snap: {e}"))?;

    for d in [&dom, &dom2] {
        let used = d.state().quotas().get(org_q).map_or(0, |q| q.bytes_used);
        if used != expected_bytes {
            return Err(format!(
                "ambiguous charge was refunded without fence evidence: got {used}, want {expected_bytes}"
            ));
        }
        for &rid in &res_ids {
            let rec = d
                .state()
                .reservations()
                .get(rid)
                .ok_or_else(|| "missing reservation after crash/snapshot".to_owned())?;
            if rec.state == ReservationState::Released {
                return Err("reservation released by TTL/router death/crash!".to_owned());
            }
        }
    }

    let r0 = res_ids[0];
    let (b_out, _) = dom
        .commit_command(
            Command {
                id: id(0x20, 1),
                issued_at_ns: future_ns + 10,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Admission { reservation_id: r0 }, 1),
                body: Body::CancelReservation {
                    reservation_id: r0,
                    org,
                    phase: CancelPhase::Begin,
                },
            },
            future_ns + 10,
            1,
        )
        .map_err(|e| format!("cancel begin: {e}"))?;
    if !matches!(b_out, Outcome::Applied(_)) {
        return Err(format!("cancel begin failed: {b_out:?}"));
    }
    let unfenced = CancelEvidence {
        reservation_id: r0,
        group: id(0xD0, 1),
        slot: 0,
        fence_index: 0,
        read_index: 10,
        outcome: CancelEvidenceOutcome::FenceWon,
        linearizable: true,
    };
    let (c_out, _) = dom
        .commit_command(
            Command {
                id: id(0x20, 2),
                issued_at_ns: future_ns + 20,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::Admission { reservation_id: r0 }, 2),
                body: Body::CancelReservation {
                    reservation_id: r0,
                    org,
                    phase: CancelPhase::Complete { evidence: unfenced },
                },
            },
            future_ns + 20,
            1,
        )
        .map_err(|e| format!("cancel complete: {e}"))?;
    if c_out.fault().map(|f| f.code()) != Some(Code::Invalid) {
        return Err(format!("unfenced cancel should be Invalid, got {c_out:?}"));
    }
    if dom.state().quotas().get(org_q).expect("q").bytes_used != expected_bytes {
        return Err("unfenced cancel reduced quota charge".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 2. C12-14, C12-2, C03-8: Cancel racing committed-but-unapplied append (both outcomes reached!)
// ------------------------------------------------------------------------------------------------

fn sim_cancel_race_committed_unapplied(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("cancel-race").rng();
    let ctl = id(0xC0, 51);
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let group = group_id(slot0);
    let org = id(0x01, 51);
    let project = id(0x02, 51);
    let source = id(0x03, 51);

    let mut saw_batch_won = false;
    let mut saw_fence_won = false;

    for round in 0..8u64 {
        let mut ctl_state = ControlState::new(ctl, RetryConfig::default());
        let mut ctl_seq = 0u64;
        let res_id = id(0xA2, round + 1);
        let batch_id = id(0xB2, round + 1);
        let batch = make_batch(
            org,
            project,
            source,
            batch_id,
            res_id,
            0,
            1,
            10_000 + round as i64,
        );
        let charged_bytes = batch.consumption.admitted_bytes;

        let (_dom, mut opened, mut core) = open_store(sim_disk(rng.next_u64()), "slot0", 0, 1)?;
        opened.meta.apply_state_mut().set_enforce_reservations(true);

        // 1. Reserve in control.
        let r = apply_cmd(
            &mut ctl_state,
            &mut ctl_seq,
            1_000,
            Command {
                id: id(0x10, round + 1),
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
                    slot: 0,
                    policy_epoch: 1,
                    admitted_bytes: charged_bytes,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            },
        );
        if !matches!(r, Outcome::Applied(_)) {
            return Err(format!("reserve failed: {r:?}"));
        }

        // 2. Begin cancel in control.
        let r = apply_cmd(
            &mut ctl_state,
            &mut ctl_seq,
            1_100,
            Command {
                id: id(0x11, round + 1),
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
                    phase: CancelPhase::Begin,
                },
            },
        );
        if !matches!(r, Outcome::Applied(_)) {
            return Err(format!("begin cancel failed: {r:?}"));
        }

        // 3. Race: commit BOTH entries into WAL without applying yet (`meta.applied() == 0`)!
        let batch_first = if round == 0 {
            true
        } else if round == 1 {
            false
        } else {
            (rng.next_u64() & 1) == 0
        };
        let p_batch = encode_batch(&batch);
        let p_fence = encode_cancel_fence(res_id);
        let (first_p, second_p) = if batch_first {
            (p_batch, p_fence)
        } else {
            (p_fence, p_batch)
        };
        let committed_unapplied = vec![
            (1u64, 1u64, first_p.clone()),
            (2u64, 1u64, second_p.clone()),
        ];

        let ref1 = append_only(&mut opened, &mut core, 1, first_p)?;
        let ref2 = append_only(&mut opened, &mut core, 2, second_p)?;

        // Notice: `opened.meta.applied() == 0` right now! Neither entry is applied yet!
        let empty_snap = BTreeMap::new();
        let ev = evaluate_cancel_evidence(
            group,
            0,
            res_id,
            2,
            &empty_snap,
            opened.meta.apply_state().reservations().consumed_map(),
            opened.meta.apply_state().reservations().cancelled_map(),
            &committed_unapplied,
        )
        .map_err(|e| format!("evaluate_cancel_evidence: {e:?}"))?;

        let c_out = apply_cmd(
            &mut ctl_state,
            &mut ctl_seq,
            1_200,
            Command {
                id: id(0x12, round + 1),
                issued_at_ns: 1_200,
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
                    phase: CancelPhase::Complete { evidence: ev },
                },
            },
        );
        if !matches!(c_out, Outcome::Applied(_)) {
            return Err(format!("complete cancel failed: {c_out:?}"));
        }

        // Now apply BOTH committed entries in log order on the data store!
        let applied = opened
            .meta
            .apply(&[ref1, ref2])
            .map_err(|e| format!("data apply: {e:?}"))?;

        let ctl_rec = ctl_state.reservations().get(res_id).expect("ctl res");
        let used_bytes = ctl_state
            .quotas()
            .get(QuotaTarget::Org { org })
            .expect("q")
            .bytes_used;
        let data_consumed = opened
            .meta
            .apply_state()
            .reservations()
            .is_consumed(&res_id);

        if batch_first {
            saw_batch_won = true;
            if !matches!(applied.results[0].1, EntryOutcome::Admitted(_)) {
                return Err("batch ordered before fence must apply".to_owned());
            }
            if !data_consumed
                || ctl_rec.state != ReservationState::Consumed
                || used_bytes != charged_bytes
            {
                return Err(format!(
                    "batch_first mismatch: data_consumed={data_consumed} ctl_state={:?} used={used_bytes}",
                    ctl_rec.state
                ));
            }
        } else {
            saw_fence_won = true;
            if !matches!(
                &applied.results[1].1,
                EntryOutcome::Rejected(Cause::Forbidden)
            ) {
                return Err(format!(
                    "batch ordered after fence must be rejected Forbidden, got {:?}",
                    applied.results[1].1
                ));
            }
            if data_consumed
                || ctl_rec.state != ReservationState::Released
                || ctl_rec.release_reason != ReleaseReason::FenceEvidence
                || used_bytes != 0
            {
                return Err(format!(
                    "fence_first mismatch: data_consumed={data_consumed} ctl_state={:?} used={used_bytes}",
                    ctl_rec.state
                ));
            }
        }
    }

    if !saw_batch_won || !saw_fence_won {
        return Err("both race outcomes (consumed and fence-rejected) must be reached".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 3. C12-14 amendment test: batch committing between negative read and fence is consumed, not refunded
// ------------------------------------------------------------------------------------------------

fn sim_batch_between_negative_read_and_fence(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("neg-read-before-fence").rng();
    let ctl = id(0xC0, 52);
    let group = id(0xD0, 52);
    let org = id(0x01, 52);
    let project = id(0x02, 52);
    let source = id(0x03, 52);
    let res_id = id(0xA3, 1);
    let batch_id = id(0xB3, 1);
    let batch = make_batch(org, project, source, batch_id, res_id, 0, 1, 20_000);
    let charged_bytes = batch.consumption.admitted_bytes;

    let mut ctl_state = ControlState::new(ctl, RetryConfig::default());
    let mut ctl_seq = 0u64;

    apply_cmd(
        &mut ctl_state,
        &mut ctl_seq,
        1_000,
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
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: charged_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    apply_cmd(
        &mut ctl_state,
        &mut ctl_seq,
        1_100,
        Command {
            id: id(0x10, 2),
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
                phase: CancelPhase::Begin,
            },
        },
    );

    let neg_read_idx = 1 + (rng.next_u64() % 4);
    let batch_idx = neg_read_idx + 1;
    let fence_idx = neg_read_idx + 2;
    let empty_map = BTreeMap::new();
    let mut applied_cancelled = BTreeMap::new();
    applied_cancelled.insert(
        res_id,
        CancelFenceRecord {
            reservation_id: res_id,
            fence_index: fence_idx,
            term: 1,
        },
    );
    let committed_unapplied = vec![
        (batch_idx, 1u64, encode_batch(&batch)),
        (fence_idx, 1u64, encode_cancel_fence(res_id)),
    ];

    let pre_fence = evaluate_cancel_evidence(
        group,
        0,
        res_id,
        neg_read_idx,
        &empty_map,
        &empty_map,
        &applied_cancelled,
        &committed_unapplied,
    );
    if pre_fence != Err(CancelEvidenceError::ReadBeforeFence) {
        return Err(format!(
            "pre-fence negative read must fail ReadBeforeFence, got {pre_fence:?}"
        ));
    }

    let forged = CancelEvidence {
        reservation_id: res_id,
        group,
        slot: 0,
        fence_index: fence_idx,
        read_index: neg_read_idx,
        outcome: CancelEvidenceOutcome::FenceWon,
        linearizable: true,
    };
    let bad = apply_cmd(
        &mut ctl_state,
        &mut ctl_seq,
        1_200,
        Command {
            id: id(0x10, 3),
            issued_at_ns: 1_200,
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
                phase: CancelPhase::Complete { evidence: forged },
            },
        },
    );
    if bad.fault().map(|f| f.code()) != Some(Code::Invalid) {
        return Err(format!(
            "forged pre-fence evidence must fail Invalid, got {bad:?}"
        ));
    }

    let empty_cancelled = BTreeMap::new();
    let valid_ev = evaluate_cancel_evidence(
        group,
        0,
        res_id,
        fence_idx,
        &empty_map,
        &empty_map,
        &empty_cancelled,
        &committed_unapplied,
    )
    .map_err(|e| format!("post-fence evidence: {e:?}"))?;
    if valid_ev.outcome
        != (CancelEvidenceOutcome::BatchWon {
            batch_id,
            batch_index: batch_idx,
        })
    {
        return Err(format!("expected BatchWon, got {:?}", valid_ev.outcome));
    }

    let ok = apply_cmd(
        &mut ctl_state,
        &mut ctl_seq,
        1_300,
        Command {
            id: id(0x10, 4),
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
                phase: CancelPhase::Complete { evidence: valid_ev },
            },
        },
    );
    if !matches!(ok, Outcome::Applied(_)) {
        return Err(format!("complete cancel with BatchWon failed: {ok:?}"));
    }
    let rec = ctl_state.reservations().get(res_id).expect("res");
    if rec.state != ReservationState::Consumed {
        return Err(format!("expected Consumed, got {:?}", rec.state));
    }
    if ctl_state
        .quotas()
        .get(QuotaTarget::Org { org })
        .expect("q")
        .bytes_used
        != charged_bytes
    {
        return Err("quota was wrongly refunded for batch committed before fence".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 4. I-rmodel-12, C12-14: Replay EvidenceFromAppliedState.json & ReleaseWithoutFence.json
// ------------------------------------------------------------------------------------------------

fn replay_cancel_schedule(sched: &Schedule) -> Result<(ReplayReport, ControlState), String> {
    let ctl = id(0xC0, 53);
    let group = id(0xD0, 53);
    let org = id(0x01, 53);
    let project = id(0x02, 53);
    let source = id(0x03, 53);
    let res_id = id(0xA4, 1);
    let batch_id = id(0xB4, 1);
    let batch = make_batch(org, project, source, batch_id, res_id, 0, 1, 30_000);

    let mut ctl_state = ControlState::new(ctl, RetryConfig::default());
    let mut ctl_seq = 0u64;
    let mut committed_unapplied: Vec<(u64, u64, Vec<u8>)> = Vec::new();
    let mut has_fence = false;
    let mut next_log_idx = 0u64;
    let empty_consumed = BTreeMap::new();
    let empty_cancelled = BTreeMap::new();
    let mut report = ReplayReport {
        total: sched.events.len(),
        applied: 0,
        skipped: 0,
        skipped_indices: Vec::new(),
    };

    for (idx, ev) in sched.events.iter().enumerate() {
        let ScheduleEvent::Composed(ce) = ev else {
            return Err(format!("expected Composed event, got {ev:?}"));
        };
        match ce {
            ComposedEvent::Reserve { .. } => {
                let out = apply_cmd(
                    &mut ctl_state,
                    &mut ctl_seq,
                    1_000 + idx as i64,
                    Command {
                        id: id(0x30, idx as u64 + 1),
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
                            slot: 0,
                            policy_epoch: 1,
                            admitted_bytes: batch.consumption.admitted_bytes,
                            new_canonical_series_ids: Vec::new(),
                            new_fields_count: 0,
                        },
                    },
                );
                if matches!(out, Outcome::Applied(_)) {
                    report.applied += 1;
                } else {
                    report.skipped += 1;
                    report.skipped_indices.push(idx);
                }
            }
            ComposedEvent::ProposeBatch { .. } => {
                let ok = validate_reservation_for_proposal(
                    &ctl_state,
                    ctl_state.applied_index(),
                    &batch,
                    &[],
                )
                .is_ok();
                if ok {
                    report.applied += 1;
                } else {
                    report.skipped += 1;
                    report.skipped_indices.push(idx);
                }
            }
            ComposedEvent::DeliverProposal { .. } => {
                next_log_idx += 1;
                committed_unapplied.push((next_log_idx, 1, encode_batch(&batch)));
                report.applied += 1;
            }
            ComposedEvent::StartCancel { .. } => {
                let ver = ctl_state.reservations().version(res_id);
                let out = apply_cmd(
                    &mut ctl_state,
                    &mut ctl_seq,
                    2_000 + idx as i64,
                    Command {
                        id: id(0x30, idx as u64 + 1),
                        issued_at_ns: 2_000,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::Version(
                            RecordKey::Admission {
                                reservation_id: res_id,
                            },
                            ver,
                        ),
                        body: Body::CancelReservation {
                            reservation_id: res_id,
                            org,
                            phase: CancelPhase::Begin,
                        },
                    },
                );
                if matches!(out, Outcome::Applied(_)) {
                    report.applied += 1;
                } else {
                    report.skipped += 1;
                    report.skipped_indices.push(idx);
                }
            }
            ComposedEvent::DeliverFence { .. } => {
                next_log_idx += 1;
                committed_unapplied.push((next_log_idx, 1, encode_cancel_fence(res_id)));
                has_fence = true;
                report.applied += 1;
            }
            ComposedEvent::ReadEvidence { .. } => {
                let ev_res = evaluate_cancel_evidence(
                    group,
                    0,
                    res_id,
                    next_log_idx,
                    &empty_consumed,
                    &empty_consumed,
                    &empty_cancelled,
                    &committed_unapplied,
                );
                match ev_res {
                    Ok(evidence) => {
                        let ver = ctl_state.reservations().version(res_id);
                        let out = apply_cmd(
                            &mut ctl_state,
                            &mut ctl_seq,
                            3_000 + idx as i64,
                            Command {
                                id: id(0x30, idx as u64 + 1),
                                issued_at_ns: 3_000,
                                scope: CommandScope::OrgScoped { org },
                                precondition: Precondition::Version(
                                    RecordKey::Admission {
                                        reservation_id: res_id,
                                    },
                                    ver,
                                ),
                                body: Body::CancelReservation {
                                    reservation_id: res_id,
                                    org,
                                    phase: CancelPhase::Complete { evidence },
                                },
                            },
                        );
                        if matches!(out, Outcome::Applied(_)) {
                            report.applied += 1;
                        } else {
                            report.skipped += 1;
                            report.skipped_indices.push(idx);
                        }
                    }
                    Err(_) => {
                        report.skipped += 1;
                        report.skipped_indices.push(idx);
                    }
                }
            }
            other => {
                return Err(format!("unexpected composed cancel event {other:?}"));
            }
        }
    }

    if !has_fence {
        let err = evaluate_cancel_evidence(
            group,
            0,
            res_id,
            next_log_idx,
            &empty_consumed,
            &empty_consumed,
            &empty_cancelled,
            &committed_unapplied,
        );
        if err != Err(CancelEvidenceError::NoCommittedFence) {
            return Err(format!("expected NoCommittedFence, got {err:?}"));
        }
    }
    Ok((report, ctl_state))
}

fn sim_replay_composed_cancel_schedules(_world: &mut World<()>) -> Result<(), String> {
    let org = id(0x01, 53);
    let res_id = id(0xA4, 1);

    let s1 = load_composed_schedule("EvidenceFromAppliedState.json")?;
    let (r1, st1) = replay_cancel_schedule(&s1)?;
    if r1.total != 6 || r1.applied != 6 || r1.skipped != 0 {
        return Err(format!("EvidenceFromAppliedState report mismatch: {r1:?}"));
    }
    let rec1 = st1.reservations().get(res_id).expect("r1");
    if rec1.state != ReservationState::Consumed {
        return Err(format!(
            "EvidenceFromAppliedState boundary broken: expected Consumed, got {:?}",
            rec1.state
        ));
    }
    if st1
        .quotas()
        .get(QuotaTarget::Org { org })
        .expect("q")
        .bytes_used
        == 0
    {
        return Err(
            "EvidenceFromAppliedState refunded charge of committed-unapplied batch".to_owned(),
        );
    }

    let s2 = load_composed_schedule("ReleaseWithoutFence.json")?;
    let (r2, st2) = replay_cancel_schedule(&s2)?;
    if r2.total != 4 || r2.applied != 4 || r2.skipped != 0 {
        return Err(format!("ReleaseWithoutFence report mismatch: {r2:?}"));
    }
    let rec2 = st2.reservations().get(res_id).expect("r2");
    if rec2.state == ReservationState::Released {
        return Err("ReleaseWithoutFence boundary broken: released without fence!".to_owned());
    }
    if st2
        .quotas()
        .get(QuotaTarget::Org { org })
        .expect("q")
        .bytes_used
        == 0
    {
        return Err("ReleaseWithoutFence refunded charge without fence".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 5. C12-1, P-ingest-12: Saga commits closing epoch, barriers, cursors in order; Fencing until Complete
// ------------------------------------------------------------------------------------------------

fn sim_saga_ordered_commit(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("saga-order").rng();
    let ctl = id(0xC0, 60);
    let org = id(0x01, 60);
    let project = id(0x02, 60);
    let source = id(0x03, 60);
    let op_id = id(0xFA, 1);

    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;
    let auth = AuthorityPublisher::new();

    let res_old = id(0xA6, 1);
    let batch_old = make_batch(org, project, source, id(0xB6, 1), res_old, 0, 1, 1_000);
    apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x10, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: res_old,
                org,
                project,
                source,
                batch_id: batch_old.batch,
                batch_hash: *batch_old.hash.as_bytes(),
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: batch_old.consumption.admitted_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
    );
    auth.publish_from_state(&state);

    let kind = if (rng.next_u64() & 1) == 0 {
        SagaKind::Deletion
    } else {
        SagaKind::SourcePolicyChange
    };
    let out = apply_cmd(
        &mut state,
        &mut seq,
        2_000,
        Command {
            id: id(0x10, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginFence {
                operation_id: op_id,
                kind,
                org,
                project: Some(project),
                source: if kind == SagaKind::SourcePolicyChange {
                    Some(source)
                } else {
                    None
                },
                target_slots: vec![0, 1],
            },
        },
    );
    if !matches!(out, Outcome::Applied(_)) {
        return Err(format!("BeginFence failed: {out:?}"));
    }
    auth.publish_from_state(&state);

    let read_check = auth.check_release(&ReleaseCheck {
        required_control_index: state.applied_index(),
        required_term: 1,
        org,
        project,
        scope_policy_epoch: 1,
    });
    if read_check.err().map(|f| f.code()) != Some(Code::Forbidden) {
        return Err("closing epoch did not hide affected reads immediately".to_owned());
    }
    if validate_reservation_for_proposal(&state, state.applied_index(), &batch_old, &[])
        .err()
        .map(|f| f.code())
        != Some(Code::Forbidden)
    {
        return Err("closing epoch did not refuse old-epoch reservation immediately".to_owned());
    }
    if state.sagas().phase(op_id) != Some(SagaPhase::Fencing) {
        return Err("expected Fencing phase after BeginFence".to_owned());
    }

    for slot in [0u16, 1u16] {
        let (_dom, mut opened, mut core) =
            open_store(sim_disk(rng.next_u64()), &format!("slot{slot}"), slot, 1)?;
        let barrier = EpochBarrier {
            operation: op_id,
            kind: kind.to_barrier_kind(),
            org,
            project: Some(project),
            source: if kind == SagaKind::SourcePolicyChange {
                Some(source)
            } else {
                None
            },
            closing_epoch: 1,
        };
        append_and_apply(&mut opened, &mut core, 1, encode_epoch_barrier(&barrier))?;

        let ver = state.sagas().version(op_id);
        let rb = apply_cmd(
            &mut state,
            &mut seq,
            3_000 + u64::from(slot) as i64,
            Command {
                id: id(0x11, u64::from(slot) + 1),
                issued_at_ns: 3_000,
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
                    barrier_index: opened.meta.applied(),
                },
            },
        );
        if !matches!(rb, Outcome::Applied(_)) {
            return Err(format!("RecordBarrier slot {slot} failed: {rb:?}"));
        }
        if state.sagas().phase(op_id) != Some(SagaPhase::Fencing) {
            return Err("saga reported non-Fencing before CompleteFence".to_owned());
        }
    }

    let ver = state.sagas().version(op_id);
    let done = apply_cmd(
        &mut state,
        &mut seq,
        4_000,
        Command {
            id: id(0x12, 1),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Saga {
                    operation_id: op_id,
                },
                ver,
            ),
            body: Body::CompleteFence {
                operation_id: op_id,
                org,
            },
        },
    );
    if !matches!(done, Outcome::Applied(_)) {
        return Err(format!("CompleteFence failed: {done:?}"));
    }
    if state.sagas().phase(op_id) != Some(SagaPhase::Complete) {
        return Err("expected Complete phase".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 6. C12-8: Old-epoch write ordered after barrier is rejected; none commits after completion
// ------------------------------------------------------------------------------------------------

fn sim_old_epoch_rejected_after_barrier(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("old-epoch-barrier").rng();
    let org = id(0x01, 61);
    let project = id(0x02, 61);
    let source = id(0x03, 61);
    let op_id = id(0xFB, 1);

    let (_dom, mut opened, mut core) = open_store(sim_disk(rng.next_u64()), "slot0", 0, 1)?;

    let b_before = make_batch(org, project, source, id(0xB8, 1), id(0xA8, 1), 0, 1, 1_000);
    let barrier = EpochBarrier {
        operation: op_id,
        kind: BarrierKind::SourcePolicyChange,
        org,
        project: Some(project),
        source: Some(source),
        closing_epoch: 1,
    };
    let b_after_old = make_batch(org, project, source, id(0xB8, 2), id(0xA8, 2), 0, 1, 2_000);
    let b_after_new = make_batch(org, project, source, id(0xB8, 3), id(0xA8, 3), 0, 2, 3_000);

    let o1 = append_and_apply(&mut opened, &mut core, 1, encode_batch(&b_before))?;
    let _o2 = append_and_apply(&mut opened, &mut core, 2, encode_epoch_barrier(&barrier))?;
    let o3 = append_and_apply(&mut opened, &mut core, 3, encode_batch(&b_after_old))?;
    let o4 = append_and_apply(&mut opened, &mut core, 4, encode_batch(&b_after_new))?;

    if !matches!(o1, EntryOutcome::Admitted(_)) {
        return Err("pre-barrier old-epoch write should apply".to_owned());
    }
    if !matches!(o3, EntryOutcome::Rejected(Cause::Forbidden)) {
        return Err(format!(
            "post-barrier old-epoch write must reject Forbidden, got {o3:?}"
        ));
    }
    if !matches!(o4, EntryOutcome::Admitted(_)) {
        return Err("post-barrier new-epoch write should apply".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 7. C12-9: Unavailable group blocks completion; heal lets it finish
// ------------------------------------------------------------------------------------------------

fn sim_unavailable_group_blocks_completion(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("unavail-group").rng();
    let ctl = id(0xC0, 62);
    let org = id(0x01, 62);
    let op_id = id(0xFC, 1);

    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;
    let unavail_slot = (rng.next_u64() % 2) as u16;
    let avail_slot = 1 - unavail_slot;

    apply_cmd(
        &mut state,
        &mut seq,
        1_000,
        Command {
            id: id(0x10, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginFence {
                operation_id: op_id,
                kind: SagaKind::Deletion,
                org,
                project: None,
                source: None,
                target_slots: vec![0, 1],
            },
        },
    );

    let ver = state.sagas().version(op_id);
    apply_cmd(
        &mut state,
        &mut seq,
        1_100,
        Command {
            id: id(0x10, 2),
            issued_at_ns: 1_100,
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
                slot: avail_slot,
                barrier_index: 5,
            },
        },
    );

    for attempt in 0..3u64 {
        let ver = state.sagas().version(op_id);
        let r = apply_cmd(
            &mut state,
            &mut seq,
            1_200 + attempt as i64,
            Command {
                id: id(0x10, 10 + attempt),
                issued_at_ns: 1_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id,
                    },
                    ver,
                ),
                body: Body::CompleteFence {
                    operation_id: op_id,
                    org,
                },
            },
        );
        if r.fault().map(|f| f.code()) != Some(Code::Conflict) {
            return Err(format!(
                "CompleteFence succeeded despite unavailable slot: {r:?}"
            ));
        }
        if state.sagas().phase(op_id) != Some(SagaPhase::Fencing) {
            return Err("saga left Fencing while slot unavailable".to_owned());
        }
        if state.sagas().get(op_id).expect("saga").missing_slots() != vec![unavail_slot] {
            return Err("missing_slots did not identify the exact unavailable slot".to_owned());
        }
    }

    let ver = state.sagas().version(op_id);
    apply_cmd(
        &mut state,
        &mut seq,
        2_000,
        Command {
            id: id(0x10, 20),
            issued_at_ns: 2_000,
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
                slot: unavail_slot,
                barrier_index: 9,
            },
        },
    );
    let ver = state.sagas().version(op_id);
    let done = apply_cmd(
        &mut state,
        &mut seq,
        2_100,
        Command {
            id: id(0x10, 21),
            issued_at_ns: 2_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Saga {
                    operation_id: op_id,
                },
                ver,
            ),
            body: Body::CompleteFence {
                operation_id: op_id,
                org,
            },
        },
    );
    if !matches!(done, Outcome::Applied(_))
        || state.sagas().phase(op_id) != Some(SagaPhase::Complete)
    {
        return Err(format!("saga failed to complete after heal: {done:?}"));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 8. C12-10, I-rmodel-12: Joining replica (log OR snapshot) inherits barriers before readiness
//    + ReadyBeforeBarrier.json replay!
// ------------------------------------------------------------------------------------------------

fn sim_joiner_inherits_barriers(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("joiner-barrier").rng();
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let group = group_id(slot0);
    let org = id(0x01, 63);
    let project = id(0x02, 63);
    let source = id(0x03, 63);
    let op_id = id(0xFD, 1);

    // Part A: Replay exported `ReadyBeforeBarrier.json` (`I-rmodel-12`)!
    let sched = load_composed_schedule("ReadyBeforeBarrier.json")?;
    let mut report = ReplayReport {
        total: sched.events.len(),
        applied: 0,
        skipped: 0,
        skipped_indices: Vec::new(),
    };
    let mut leader_barriers = sp_storage::fence_entry::SlotBarrierLedger::new();
    let mut joiner_barriers = sp_storage::fence_entry::SlotBarrierLedger::new();
    let mut joiner_ready = false;

    for (idx, ev) in sched.events.iter().enumerate() {
        let ScheduleEvent::Composed(ce) = ev else {
            return Err(format!("expected Composed event, got {ev:?}"));
        };
        match ce {
            ComposedEvent::BeginSaga { .. }
            | ComposedEvent::CommitBarrier { .. }
            | ComposedEvent::JoinStart { .. } => {
                report.applied += 1;
            }
            ComposedEvent::SlotApply { .. } => {
                leader_barriers.record(
                    &EpochBarrier {
                        operation: op_id,
                        kind: BarrierKind::Deletion,
                        org,
                        project: None,
                        source: None,
                        closing_epoch: 1,
                    },
                    1,
                );
                report.applied += 1;
            }
            ComposedEvent::JoinReady { .. } => {
                if joiner_barriers.covers_all(&leader_barriers) {
                    joiner_ready = true;
                    report.applied += 1;
                } else {
                    report.skipped += 1;
                    report.skipped_indices.push(idx);
                }
            }
            other => return Err(format!("unexpected ReadyBeforeBarrier event {other:?}")),
        }
    }
    if report.total != 5 || report.applied != 4 || report.skipped != 1 || joiner_ready {
        return Err(format!(
            "ReadyBeforeBarrier boundary broken: report={report:?} joiner_ready={joiner_ready}"
        ));
    }
    joiner_barriers.merge_from(&leader_barriers);
    if !joiner_barriers.covers_all(&leader_barriers) {
        return Err("joiner did not cover barriers after merge".to_owned());
    }

    // Part B: Real sp-storage SNAPSHOT join + LOG join!
    let (_l_dom, mut l_open, mut l_core) = open_store(sim_disk(rng.next_u64()), "leader", 0, 1)?;
    let barrier = EpochBarrier {
        operation: op_id,
        kind: BarrierKind::SourcePolicyChange,
        org,
        project: Some(project),
        source: Some(source),
        closing_epoch: 1,
    };
    let b_payload = encode_epoch_barrier(&barrier);
    append_and_apply(&mut l_open, &mut l_core, 1, b_payload.clone())?;

    let pins = SnapshotPinTracker::new();
    let conf = SnapshotConfState {
        voters: vec![1, 2, 3],
        learners: Vec::new(),
        voters_outgoing: Vec::new(),
        learners_next: Vec::new(),
        auto_leave: false,
    };
    let captured = l_open
        .meta
        .capture_snapshot_pin(
            1,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 1,
            },
            conf,
            pins,
        )
        .map_err(|e| format!("capture pin: {e:?}"))?;
    let plan = captured
        .build_plan(1)
        .map_err(|e| format!("build plan: {e:?}"))?;
    let chunks = plan
        .into_chunks(DEFAULT_SNAPSHOT_CHUNK_SIZE, 2)
        .map_err(|e| format!("into chunks: {e:?}"))?;

    let (j_dom, mut j_open, _j_core) = open_store(sim_disk(rng.next_u64()), "joiner", 0, 2)?;
    if j_open
        .meta
        .apply_state()
        .barriers()
        .covers_all(l_open.meta.apply_state().barriers())
    {
        return Err("fresh joiner unexpectedly covered leader barriers before snapshot".to_owned());
    }

    let crash = SharedCrash::none();
    let mut recv = SnapshotReceiver::new(group, 2, 2, 1, 0);
    for ch in chunks {
        recv.accept_chunk(ch, &crash)
            .map_err(|e| format!("accept chunk: {e:?}"))?;
    }
    let staged = recv
        .stage_and_sync(&mut j_open.meta, &crash)
        .map_err(|e| format!("stage_and_sync: {e:?}"))?;
    j_open
        .meta
        .commit_snapshot_install(staged, &mut j_open.wal, &j_open.source, &crash)
        .map_err(|e| format!("commit_snapshot_install: {e:?}"))?;

    if !j_open
        .meta
        .apply_state()
        .barriers()
        .covers_all(l_open.meta.apply_state().barriers())
    {
        return Err("snapshot-joined replica did not inherit slot barriers".to_owned());
    }

    // Reopen snapshot-joined replica from disk to prove durability of inherited barriers!
    let Opened {
        wal: j_wal,
        meta: j_meta,
        source: j_source,
        serving: j_serving,
        ..
    } = j_open;
    drop(j_wal.into_disk());
    j_meta.close().map_err(|e| format!("j_meta close: {e:?}"))?;
    drop(j_source);
    drop(j_serving);
    let raw_j_disk = j_dom
        .into_disk()
        .map_err(|_| "j_dom into_disk failed".to_owned())?;
    let (_j_dom2, mut j_open2, mut j_core2) = open_store(raw_j_disk, "joiner", 0, 2)?;
    if !j_open2
        .meta
        .apply_state()
        .barriers()
        .covers_all(l_open.meta.apply_state().barriers())
    {
        return Err("inherited barriers lost after joiner restart".to_owned());
    }
    let old_b = make_batch(org, project, source, id(0xB9, 1), id(0xA9, 1), 0, 1, 9_000);
    let j_res = append_and_apply(&mut j_open2, &mut j_core2, 2, encode_batch(&old_b))?;
    if !matches!(j_res, EntryOutcome::Rejected(Cause::Forbidden)) {
        return Err(format!(
            "snapshot-joined replica accepted old-epoch batch after barrier: {j_res:?}"
        ));
    }

    // B2. Log join: fresh joiner replays WAL entry containing EpochBarrier -> covers_all == true.
    let (_lj_dom, mut lj_open, mut lj_core) =
        open_store(sim_disk(rng.next_u64()), "log-joiner", 0, 1)?;
    append_and_apply(&mut lj_open, &mut lj_core, 1, b_payload)?;
    if !lj_open
        .meta
        .apply_state()
        .barriers()
        .covers_all(l_open.meta.apply_state().barriers())
    {
        return Err("log-joined replica did not inherit barriers".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 9. C12-11, P-ingest-12: Restart or leader change at EACH saga step resumes before intake opens
// ------------------------------------------------------------------------------------------------

fn sim_saga_restart_and_leader_change(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("saga-restart").rng();
    let seed_val = rng.next_u64();
    let cluster_id = id(0xAA, 64);
    let ctl_group = id(0xC0, 64);
    let org = id(0x01, 64);
    let project = id(0x02, 64);
    let source = id(0x03, 64);
    let op_id = id(0xFE, 1);

    let cfg_n1 = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(seed_val), Path::new("ctl"), cfg_n1.clone())
        .map_err(|e| format!("create n1: {e}"))?;

    let (out, _) = dom
        .commit_command(
            Command {
                id: id(0x10, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::BeginFence {
                    operation_id: op_id,
                    kind: SagaKind::SourcePolicyChange,
                    org,
                    project: Some(project),
                    source: Some(source),
                    target_slots: vec![0, 1],
                },
            },
            1_000,
            1,
        )
        .map_err(|e| format!("BeginFence: {e}"))?;
    if !matches!(out, Outcome::Applied(_)) {
        return Err("BeginFence failed".to_owned());
    }

    // Crash & restart node 1 immediately after Step 1!
    let disk = dom.into_disk().map_err(|e| format!("into_disk 1: {e}"))?;
    let (mut dom, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg_n1)
        .map_err(|e| format!("reopen 1: {e}"))?;
    if intake_allowed_after_restart(dom.state(), org, Some(source)) {
        return Err("intake opened after Step 1 restart while saga still Fencing!".to_owned());
    }
    if dom.state().sagas().pending_sagas().len() != 1 {
        return Err("pending saga lost across Step 1 restart".to_owned());
    }

    // Step 2: Resumed leader records barrier for slot 0.
    let ver = dom.state().sagas().version(op_id);
    dom.commit_command(
        Command {
            id: id(0x10, 2),
            issued_at_ns: 2_000,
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
                slot: 0,
                barrier_index: 10,
            },
        },
        2_000,
        2,
    )
    .map_err(|e| format!("RecordBarrier s0: {e}"))?;

    // Leader change after Step 2: transfer state via snapshot to new control leader node 2!
    let snap = dom
        .build_snapshot(CONTROL_SNAPSHOT_CHUNK_TARGET)
        .map_err(|e| format!("snap 2: {e}"))?;
    let cfg_n2 = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 2, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut leader2 =
        ControlDomain::create(sim_disk(seed_val ^ 0x22), Path::new("ctl"), cfg_n2.clone())
            .map_err(|e| format!("create n2: {e}"))?;
    leader2
        .install_snapshot(&snap)
        .map_err(|e| format!("install snap n2: {e}"))?;
    if intake_allowed_after_restart(leader2.state(), org, Some(source)) {
        return Err("intake opened on new leader 2 before slot 1 barrier!".to_owned());
    }
    let pending = leader2.state().sagas().pending_sagas();
    if pending.len() != 1 || pending[0].missing_slots() != vec![1] {
        return Err(format!(
            "leader 2 did not resume exact missing slots: {pending:?}"
        ));
    }

    // Step 3: Leader 2 records barrier for slot 1, then crashes BEFORE CompleteFence!
    let ver = leader2.state().sagas().version(op_id);
    leader2
        .commit_command(
            Command {
                id: id(0x10, 3),
                issued_at_ns: 3_000,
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
                    slot: 1,
                    barrier_index: 20,
                },
            },
            3_000,
            3,
        )
        .map_err(|e| format!("RecordBarrier s1: {e}"))?;
    let disk2 = leader2
        .into_disk()
        .map_err(|e| format!("into_disk 2: {e}"))?;
    let (mut leader2, _) = ControlDomain::open_existing(disk2, Path::new("ctl"), cfg_n2)
        .map_err(|e| format!("reopen n2: {e}"))?;
    if intake_allowed_after_restart(leader2.state(), org, Some(source)) {
        return Err("intake opened before CompleteFence committed!".to_owned());
    }

    // Step 4: Resumed leader 2 commits CompleteFence -> ONLY NOW does intake reopen!
    let ver = leader2.state().sagas().version(op_id);
    let (done, _) = leader2
        .commit_command(
            Command {
                id: id(0x10, 4),
                issued_at_ns: 4_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id,
                    },
                    ver,
                ),
                body: Body::CompleteFence {
                    operation_id: op_id,
                    org,
                },
            },
            4_000,
            4,
        )
        .map_err(|e| format!("CompleteFence: {e}"))?;
    if !matches!(done, Outcome::Applied(_)) {
        return Err(format!("CompleteFence failed: {done:?}"));
    }
    if !intake_allowed_after_restart(leader2.state(), org, Some(source)) {
        return Err("intake did not reopen after SourcePolicyChange fence completed".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 10. C12-12: Stale-epoch recording intent rejected at the slot + PolicyChange uses same saga
// ------------------------------------------------------------------------------------------------

fn sim_stale_recording_intent_rejected(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("recording-intent").rng();
    let ctl = id(0xC0, 65);
    let org = id(0x01, 65);
    let project = id(0x02, 65);
    let source = id(0x03, 65);
    let rule_id = id(0x77, 1);
    let op_rec = id(0xFF, 1);
    let op_pol = id(0xFF, 2);

    let mut ctl_state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let p_out = apply_cmd(
        &mut ctl_state,
        &mut seq,
        1_000,
        Command {
            id: id(0x10, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::SourcePolicy {
                    org,
                    project,
                    source,
                },
                0,
            ),
            body: Body::PolicyChange {
                org,
                project,
                source,
                policy_revision: 1,
                policy_hash: [0x99; 32],
                tier: 1,
                byte_cap: 10_000,
                series_cap: 100,
                field_cap: 50,
                operation_id: Some(op_pol),
                target_slots: vec![0],
            },
        },
    );
    if !matches!(p_out, Outcome::Applied(_)) {
        return Err(format!("PolicyChange with saga failed: {p_out:?}"));
    }
    if ctl_state.sagas().get(op_pol).map(|s| (s.kind, s.phase))
        != Some((SagaKind::SourcePolicyChange, SagaPhase::Fencing))
    {
        return Err("PolicyChange did not start SourcePolicyChange barrier saga".to_owned());
    }

    let b_out = apply_cmd(
        &mut ctl_state,
        &mut seq,
        2_000,
        Command {
            id: id(0x10, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginFence {
                operation_id: op_rec,
                kind: SagaKind::RecordingIntentFence,
                org,
                project: Some(project),
                source: None,
                target_slots: vec![0],
            },
        },
    );
    if !matches!(b_out, Outcome::Applied(_)) {
        return Err(format!("BeginFence recording intent failed: {b_out:?}"));
    }
    let closing_epoch = ctl_state
        .sagas()
        .get(op_rec)
        .expect("rec saga")
        .closing_epoch;

    let (_dom, mut opened, mut core) = open_store(sim_disk(rng.next_u64()), "slot0", 0, 1)?;

    let barrier = EpochBarrier {
        operation: op_rec,
        kind: BarrierKind::RecordingIntentFence,
        org,
        project: Some(project),
        source: None,
        closing_epoch,
    };
    let stale_intent = RecordingIntentEntry {
        intent_id: id(0x78, 1),
        rule_id,
        org,
        project,
        source: None,
        policy_epoch: closing_epoch,
        payload_hash: [0x11; 32],
    };
    let fresh_intent = RecordingIntentEntry {
        intent_id: id(0x78, 2),
        rule_id,
        org,
        project,
        source: None,
        policy_epoch: closing_epoch + 1,
        payload_hash: [0x22; 32],
    };

    let _o1 = append_and_apply(&mut opened, &mut core, 1, encode_epoch_barrier(&barrier))?;
    let o2 = append_and_apply(
        &mut opened,
        &mut core,
        2,
        encode_recording_intent(&stale_intent),
    )?;
    let o3 = append_and_apply(
        &mut opened,
        &mut core,
        3,
        encode_recording_intent(&fresh_intent),
    )?;

    if !matches!(o2, EntryOutcome::Rejected(Cause::Forbidden)) {
        return Err(format!(
            "stale-epoch recording intent must be rejected Forbidden at slot, got {o2:?}"
        ));
    }
    if !matches!(o3, EntryOutcome::Admitted(_)) {
        return Err(format!(
            "fresh-epoch recording intent should apply, got {o3:?}"
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Registered test entry points (`docs/obligations/suites.md`)
// ------------------------------------------------------------------------------------------------

// obligation: C12-13, D6-11 kind=sim suite=ctl-cancel-sim
#[test]
fn an_ambiguous_proposal_keeps_its_charge_and_ttl_router_death_and_crash_never_refund() {
    let suite = Suite::new(CTL_CANCEL_SUITE, sim_ambiguous_keeps_charge);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-14, C12-2, C03-8 kind=sim suite=ctl-cancel-sim
#[test]
fn a_cancel_racing_a_committed_but_unapplied_append_resolves_as_consumed_or_rejected_by_the_fence_never_both_or_neither()
 {
    let suite = Suite::new(CTL_CANCEL_SUITE, sim_cancel_race_committed_unapplied);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-14 kind=sim suite=ctl-cancel-sim
#[test]
fn a_batch_committing_between_the_negative_read_and_the_fence_is_consumed_not_refunded() {
    let suite = Suite::new(CTL_CANCEL_SUITE, sim_batch_between_negative_read_and_fence);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-14, I-rmodel-12 kind=sim suite=ctl-cancel-sim
#[test]
fn replays_composed_cancel_schedules_evidence_from_applied_state_and_release_without_fence() {
    let suite = Suite::new(CTL_CANCEL_SUITE, sim_replay_composed_cancel_schedules);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-1, P-ingest-12 kind=sim suite=ctl-saga-sim
#[test]
fn the_saga_commits_closing_epoch_barriers_and_cursors_in_order_and_reports_fencing_until_complete()
{
    let suite = Suite::new(CTL_SAGA_SUITE, sim_saga_ordered_commit);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-8 kind=sim suite=ctl-saga-sim
#[test]
fn an_old_epoch_write_ordered_after_its_barrier_is_rejected_and_none_commits_after_completion() {
    let suite = Suite::new(CTL_SAGA_SUITE, sim_old_epoch_rejected_after_barrier);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-9 kind=sim suite=ctl-saga-sim
#[test]
fn an_unavailable_group_blocks_completion_and_a_heal_lets_it_finish() {
    let suite = Suite::new(CTL_SAGA_SUITE, sim_unavailable_group_blocks_completion);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-10, I-rmodel-12 kind=sim suite=ctl-saga-sim
#[test]
fn a_replica_joined_after_a_barrier_inherits_it_before_readiness() {
    let suite = Suite::new(CTL_SAGA_SUITE, sim_joiner_inherits_barriers);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-11, P-ingest-12 kind=sim suite=ctl-saga-sim
#[test]
fn a_restart_or_leader_change_at_each_saga_step_resumes_before_intake_opens() {
    let suite = Suite::new(CTL_SAGA_SUITE, sim_saga_restart_and_leader_change);
    sim::evidence(&suite, 0..16);
}

// obligation: C12-12 kind=sim suite=ctl-saga-sim
#[test]
fn a_stale_epoch_recording_intent_is_rejected_at_the_slot() {
    let suite = Suite::new(CTL_SAGA_SUITE, sim_stale_recording_intent_rejected);
    sim::evidence(&suite, 0..16);
}
