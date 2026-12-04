//! Data-to-control effect pump and idempotent finalization simulation tests (`plan2` Task 2.18).
//!
//! Covers obligations `C05-17`, `C12-2`, and `C03-8` under suite `ctl-effects-sim`.

use std::path::Path;
use std::sync::Arc;

use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition};
use sp_control::pump::{EffectHwmLedger, EffectPump, PumpCrashStep};
use sp_control::reserve::ReservationState;
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_control::table::LedgerTable;
use sp_durablefs::Domain;
use sp_model::{
    Code, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot, Signal,
    Value, hash_canonical,
};
use sp_sim::{DiskConfig, Rng, Seed, SimClock, SimDisk, Suite, Trace, Wall, World, sim};
use sp_storage::apply::{EntryOutcome, EntryRef};
use sp_storage::entry::encode_batch;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const CTL_EFFECTS_SUITE: &str = "ctl-effects-sim";
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn open_store(
    disk: SimDisk,
    dir: &str,
    slot_no: u16,
) -> Result<(Domain<SimDisk>, Opened<SimDisk>, WalCore), String> {
    let domain = Domain::open(disk, Path::new(dir)).map_err(|e| format!("domain: {e}"))?;
    let s = RouteSlot::new(slot_no).expect("slot");
    let cfg = StoreConfig {
        slot: s,
        group: group_id(s),
        incarnation: 1,
        segment_bytes: 16 * 512,
        domain: dir.to_owned(),
    };
    let opened = GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None)
        .map_err(|e| format!("open group: {e:?}"))?;
    let core = WalCore::new(
        CoreConfig {
            incarnation: 1,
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

fn append_and_apply(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    payload: Vec<u8>,
) -> Result<EntryOutcome, String> {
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
    let staged = opened
        .meta
        .apply(&[EntryRef {
            index,
            term: 1,
            locator,
            payload: Arc::new(payload),
        }])
        .map_err(|e| format!("meta apply: {e:?}"))?;
    Ok(staged.results[0].1.clone())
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
    reservation_id: Id,
    idx: u64,
) -> NormalizedBatch {
    let slot = RouteSlot::new(0).expect("slot 0");
    let mut owner_key = Vec::new();
    for nonce in 0u64..100_000 {
        owner_key = format!("eff-s-{idx}-{nonce}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Metric, &owner_key) == slot {
            break;
        }
    }
    let rec = Record {
        kind: Signal::Metric,
        owner_key,
        time_ns: 1_000 + (idx as i64) * 100,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Sample(Value::Count(idx)),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(reservation_id, &records);
    NormalizedBatch {
        org,
        project,
        source,
        producer: id(0x04, 1),
        slot,
        batch: batch_id,
        hash: hash_canonical(format!("{{\"eff\":{idx}}}").as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn sim_finalization_idempotent(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("eff-idempotent").rng();
    let ctl = id(0xC0, 30);
    let org = id(0x01, 30);
    let project = id(0x02, 30);
    let source = id(0x03, 30);
    let group_a = id(0xD0, 1);
    let group_b = id(0xD0, 2);

    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let count = 12 + (rng.next_u64() % 10);
    let mut hwm_a = 0u64;
    let mut hwm_b = 0u64;

    for i in 1..=count {
        let use_a = (rng.next_u64() & 1) == 0;
        let (group, slot, data_idx) = if use_a {
            hwm_a += 1;
            (group_a, 0u16, hwm_a)
        } else {
            hwm_b += 1;
            (group_b, 1u16, hwm_b)
        };
        let res_id = id(0xA1, i);
        let batch_id = id(0xB1, i);

        // 1. Reserve admission.
        let r = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x10, i),
                issued_at_ns: 1_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: res_id,
                    org,
                    project,
                    source,
                    batch_id,
                    batch_hash: [i as u8; 32],
                    slot,
                    policy_epoch: 1,
                    admitted_bytes: 128,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            },
        );
        if !matches!(r, Outcome::Applied(_)) {
            return Err(format!("reserve {i} failed: {r:?}"));
        }

        // 2. First FinalizeAdmission applies and advances group HWM.
        let fin_cmd = Command {
            id: id(0x20, i),
            issued_at_ns: 2_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::FinalizeAdmission {
                group,
                slot,
                index: data_idx,
                reservation_id: res_id,
                batch_id,
                org,
            },
        };
        let r1 = apply_cmd(&mut state, &mut seq, fin_cmd.clone());
        if !matches!(r1, Outcome::Applied(_)) {
            return Err(format!("finalize {i} failed: {r1:?}"));
        }

        // 3. Duplicate delivery with a BRAND-NEW command ID (pump retry after leader failover)
        //    MUST be idempotent by (reservation_id, batch_id) and HWM!
        let dup_cmd = Command {
            id: id(0x30, i),
            ..fin_cmd.clone()
        };
        let r_dup = apply_cmd(&mut state, &mut seq, dup_cmd);
        if !matches!(r_dup, Outcome::Applied(_)) {
            return Err(format!("duplicate finalize {i} not idempotent: {r_dup:?}"));
        }

        // 4. Conflicting batch_id for the same reservation_id MUST be refused Conflict!
        let bad_batch_cmd = Command {
            id: id(0x40, i),
            issued_at_ns: 2_500 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::FinalizeAdmission {
                group,
                slot,
                index: data_idx + 100,
                reservation_id: res_id,
                batch_id: id(0xEE, i),
                org,
            },
        };
        let r_bad = apply_cmd(&mut state, &mut seq, bad_batch_cmd);
        if r_bad.fault().map(|f| f.code()) != Some(Code::Conflict) {
            return Err(format!(
                "conflicting batch_id finalization should reject Conflict, got {r_bad:?}"
            ));
        }

        let rec = state
            .reservations()
            .get(res_id)
            .ok_or_else(|| "missing reservation".to_owned())?;
        if rec.state != ReservationState::Consumed || rec.finalize_count != 1 {
            return Err(format!(
                "reservation {i} finalized {} times (state {:?})",
                rec.finalize_count, rec.state
            ));
        }
        if state.effect_hwms().high_water(group) != data_idx {
            return Err(format!(
                "group HWM mismatch: got {}, want {data_idx}",
                state.effect_hwms().high_water(group)
            ));
        }
    }

    // One record per group in EffectHwmLedger, independent of total history (`C05-17`)!
    let expected_groups = usize::from(hwm_a > 0) + usize::from(hwm_b > 0);
    if state.effect_hwms().record_count() != expected_groups {
        return Err(format!(
            "EffectHwmLedger must hold 1 record per group ({expected_groups}), got {}",
            state.effect_hwms().record_count()
        ));
    }
    if EffectHwmLedger::MAX_VALUE_BYTES > 32 {
        return Err("EffectHwmLedger value bound too large".to_owned());
    }
    Ok(())
}

fn sim_effect_pump_crash_sweep(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("eff-pump-crash").rng();
    let seed_u64 = rng.next_u64();
    let ctl = id(0xC0, 31);
    let org = id(0x01, 31);
    let project = id(0x02, 31);
    let source = id(0x03, 31);
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let group_id_0 = group_id(slot0);

    let mut ctl_state = ControlState::new(ctl, RetryConfig::default());
    let mut ctl_seq = 0u64;

    // Open a real durable data GroupStore (WAL + redb MetaStore).
    let disk = SimDisk::new(
        DiskConfig::default(),
        Seed(seed_u64),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    );
    let (mut domain, mut opened, mut core) = open_store(disk, "slot0", 0)?;
    opened.meta.apply_state_mut().set_enforce_reservations(true);

    // Reserve and apply 12 batches into the data group (3 batches per crash step).
    let n_batches = 12u64;
    let mut res_ids = Vec::new();
    for i in 1..=n_batches {
        let res_id = id(0xA2, i);
        let batch_id = id(0xB2, i);
        let batch = make_batch(org, project, source, batch_id, res_id, i);
        let r = apply_cmd(
            &mut ctl_state,
            &mut ctl_seq,
            Command {
                id: id(0x50, i),
                issued_at_ns: 1_000 + i as i64,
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
        if !matches!(r, Outcome::Applied(_)) {
            return Err(format!("reserve {i}: {r:?}"));
        }

        let res = append_and_apply(&mut opened, &mut core, i, encode_batch(&batch))?;
        if !matches!(res, EntryOutcome::Admitted(_)) {
            return Err(format!("data apply {i} rejected: {res:?}"));
        }
        res_ids.push(res_id);
    }

    let all_effects = opened.meta.apply_state().reservations().effects_above(0);
    if all_effects.len() != n_batches as usize {
        return Err(format!(
            "expected {n_batches} effects, got {}",
            all_effects.len()
        ));
    }

    let reopen_store = |domain: Domain<SimDisk>,
                        opened: Opened<SimDisk>|
     -> Result<(Domain<SimDisk>, Opened<SimDisk>, WalCore), String> {
        let Opened {
            wal,
            meta,
            source,
            serving,
            ..
        } = opened;
        drop(wal.into_disk());
        meta.close().map_err(|e| format!("close: {e:?}"))?;
        drop(source);
        drop(serving);
        let raw_disk = domain
            .into_disk()
            .map_err(|_| "domain into_disk failed".to_owned())?;
        let (d2, mut o2, c2) = open_store(raw_disk, "slot0", 0)?;
        o2.meta.apply_state_mut().set_enforce_reservations(true);
        Ok((d2, o2, c2))
    };

    // Sweep EVERY PumpCrashStep with duplicate delivery and durable reopen from disk!
    let steps = [
        PumpCrashStep::BeforeSend,
        PumpCrashStep::InFlightBeforeControlApply,
        PumpCrashStep::AfterControlApplyBeforeCheckpoint,
        PumpCrashStep::AfterCheckpointPersisted,
    ];
    let mut pump = EffectPump::recover_from_applied(
        group_id_0,
        0,
        opened.meta.apply_state().reservations().effect_cursor(),
        &all_effects,
    );
    let mut cmd_nonce = 1_000u64;

    for (idx, crash_step) in steps.iter().copied().cycle().enumerate() {
        if pump.pending_len() == 0 && pump.inflight().is_none() {
            break;
        }
        if idx > 64 {
            return Err("effect pump did not converge within 64 iterations".to_owned());
        }

        if crash_step == PumpCrashStep::BeforeSend {
            let (d2, o2, c2) = reopen_store(domain, opened)?;
            domain = d2;
            opened = o2;
            core = c2;
            pump = EffectPump::recover_from_applied(
                group_id_0,
                0,
                opened.meta.apply_state().reservations().effect_cursor(),
                &all_effects,
            );
        }

        cmd_nonce += 1;
        let Some((eff, cmd)) = pump.next_command(id(0x70, cmd_nonce), 5_000 + cmd_nonce as i64)
        else {
            continue;
        };

        if eff.index <= pump.checkpoint_cursor() {
            return Err(format!(
                "pump emitted index {} <= checkpoint {}",
                eff.index,
                pump.checkpoint_cursor()
            ));
        }

        match crash_step {
            PumpCrashStep::InFlightBeforeControlApply => {
                pump.on_send_failed();
                pump = EffectPump::recover_from_applied(
                    group_id_0,
                    0,
                    opened.meta.apply_state().reservations().effect_cursor(),
                    &all_effects,
                );
                continue;
            }
            PumpCrashStep::AfterControlApplyBeforeCheckpoint => {
                let out1 = apply_cmd(&mut ctl_state, &mut ctl_seq, cmd.clone());
                if !matches!(out1, Outcome::Applied(_)) {
                    return Err(format!("control apply failed: {out1:?}"));
                }
                cmd_nonce += 1;
                let dup = pump
                    .retry_inflight(id(0x70, cmd_nonce), 5_000 + cmd_nonce as i64)
                    .expect("inflight");
                let out_dup = apply_cmd(&mut ctl_state, &mut ctl_seq, dup);
                if !matches!(out_dup, Outcome::Applied(_)) {
                    return Err(format!("duplicate control apply failed: {out_dup:?}"));
                }
                let persisted_before = opened.meta.apply_state().reservations().effect_cursor();
                pump =
                    EffectPump::recover_from_applied(group_id_0, 0, persisted_before, &all_effects);
                cmd_nonce += 1;
                if let Some((eff2, cmd2)) =
                    pump.next_command(id(0x70, cmd_nonce), 5_100 + cmd_nonce as i64)
                {
                    let out2 = apply_cmd(&mut ctl_state, &mut ctl_seq, cmd2);
                    if !matches!(out2, Outcome::Applied(_)) {
                        return Err(format!("replayed finalize failed: {out2:?}"));
                    }
                    let cursor = pump.on_control_acked(eff2.index);
                    opened
                        .meta
                        .persist_effect_cursor(cursor)
                        .map_err(|e| format!("persist cursor: {e:?}"))?;
                }
            }
            PumpCrashStep::BeforeSend | PumpCrashStep::AfterCheckpointPersisted => {
                let out1 = apply_cmd(&mut ctl_state, &mut ctl_seq, cmd);
                if !matches!(out1, Outcome::Applied(_)) {
                    return Err(format!("control apply failed: {out1:?}"));
                }
                if (rng.next_u64() & 1) == 0 {
                    cmd_nonce += 1;
                    let dup = pump
                        .retry_inflight(id(0x70, cmd_nonce), 5_200 + cmd_nonce as i64)
                        .expect("inflight");
                    let out_dup = apply_cmd(&mut ctl_state, &mut ctl_seq, dup);
                    if !matches!(out_dup, Outcome::Applied(_)) {
                        return Err(format!("dup failed: {out_dup:?}"));
                    }
                }
                let cursor = pump.on_control_acked(eff.index);
                opened
                    .meta
                    .persist_effect_cursor(cursor)
                    .map_err(|e| format!("persist cursor: {e:?}"))?;
                if crash_step == PumpCrashStep::AfterCheckpointPersisted {
                    let (d2, o2, c2) = reopen_store(domain, opened)?;
                    domain = d2;
                    opened = o2;
                    core = c2;
                    if opened.meta.apply_state().reservations().effect_cursor() != cursor {
                        return Err("persisted effect cursor lost across crash".to_owned());
                    }
                    pump = EffectPump::recover_from_applied(group_id_0, 0, cursor, &all_effects);
                }
            }
        }
    }
    let _ = core;

    for rid in res_ids {
        let rec = ctl_state
            .reservations()
            .get(rid)
            .ok_or_else(|| "missing reservation".to_owned())?;
        if rec.state != ReservationState::Consumed || rec.finalize_count != 1 {
            return Err(format!(
                "reservation {rid} expected Consumed with finalize_count=1, got {:?} ({})",
                rec.state, rec.finalize_count
            ));
        }
    }
    if ctl_state.effect_hwms().high_water(group_id_0) != n_batches {
        return Err(format!(
            "expected HWM {n_batches}, got {}",
            ctl_state.effect_hwms().high_water(group_id_0)
        ));
    }
    if ctl_state.effect_hwms().record_count() != 1 {
        return Err(format!(
            "expected exactly 1 HWM record for group, got {}",
            ctl_state.effect_hwms().record_count()
        ));
    }
    if opened.meta.apply_state().reservations().effect_cursor() != n_batches {
        return Err("data effect cursor behind HWM".to_owned());
    }
    Ok(())
}

// obligation: C12-2, C05-17 kind=sim suite=ctl-effects-sim
#[test]
fn finalization_is_idempotent_by_reservation_and_batch_id() {
    let suite = Suite::new(CTL_EFFECTS_SUITE, sim_finalization_idempotent);
    sim::evidence(&suite, 0..16);
}

// obligation: C05-17, C03-8 kind=sim suite=ctl-effects-sim
#[test]
fn a_data_to_control_effect_applies_once_under_duplicate_delivery_and_a_crash_at_every_pump_step() {
    let suite = Suite::new(CTL_EFFECTS_SUITE, sim_effect_pump_crash_sweep);
    sim::evidence(&suite, 0..16);
}
