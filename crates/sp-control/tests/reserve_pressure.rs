//! Disk-pressure reservation gating and reserved-capacity simulation tests (`plan2` Task 2.19;
//! D112 PR-11, obligations `D12-2`, `D12-15`).

use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_control::audit::AuditAction;
use sp_control::command::{Body, Command, CommandError, CommandScope, ControlEntry, Precondition};
use sp_control::layout::CONTROL_GROUP_ID;
use sp_control::reserve::{
    QuotaTarget, ReservationPressureError, canonical_series_id,
    validate_reservation_for_proposal_with_pressure,
};
use sp_control::retry::RetryConfig;
use sp_control::store::{
    ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity, ControlStoreError,
};
use sp_model::{
    Code, Ctx, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot, Signal,
    Value, hash_canonical,
};
use sp_sim::{
    DiskConfig, MeterError, Rng, Seed, SimClock, SimDisk, SimPressureMeter, Suite, Trace, Wall,
    World, sim,
};
use sp_storage::engine::{Engine, EngineConfig, Limits, PressureConfig, Readiness, UnreadyReason};
use sp_storage::erase_guard::NoGuard;
use sp_storage::pressure::{IntakeLoss, PressureClass, PressureRefusal, PressureTracker};
use sp_storage::receipt::ReceiptRequest;
use sp_storage::scan::ReadLimits;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk};
use sp_storage::store::SharedCrash;

const PRESSURE_SIM_SUITE: &str = "pressure-sim";
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn slot(n: u16) -> RouteSlot {
    RouteSlot::new(n).expect("valid slot")
}

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(ADMITTED_NS))),
    )
}

fn scope_for(org: Id, project: Id, source: Id) -> Scope {
    issue_scope(
        org,
        source,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::TelemetryRead),
        ],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn make_signal_batch(
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
    s: RouteSlot,
    batch_no: u64,
    res_id: Id,
    signals: &[Signal],
) -> NormalizedBatch {
    let mut records = Vec::with_capacity(signals.len());
    for (idx, &kind) in signals.iter().enumerate() {
        let mut owner_key = Vec::new();
        for nonce in 0u64..100_000 {
            owner_key = format!("p-{batch_no}-{idx}-{nonce}").into_bytes();
            if RouteSlot::owner(&org, &project, kind, &owner_key) == s {
                break;
            }
        }
        let payload = match kind {
            Signal::Metric => Payload::Sample(Value::Count(batch_no + idx as u64)),
            _ => Payload::Body(format!("body-{batch_no}-{idx}").into_bytes()),
        };
        records.push(Record {
            kind,
            owner_key,
            time_ns: ((batch_no * 100) + idx as u64) as i64,
            admitted_ns: ADMITTED_NS,
            retain_until_ns: RETAIN_NS,
            payload,
        });
    }
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let batch_id = id(0xB0, batch_no);
    let hash = hash_canonical(format!("{{\"b\":{batch_no},\"s\":{}}}", signals.len()).as_bytes())
        .expect("hash");
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: s,
        batch: batch_id,
        hash,
        policy_epoch: 1,
        policy_hash: [0x55; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn reserve_cmd(
    cmd_id: Id,
    org: Id,
    project: Id,
    source: Id,
    batch: &NormalizedBatch,
    series: Vec<[u8; 16]>,
) -> Command {
    Command {
        id: cmd_id,
        issued_at_ns: ADMITTED_NS as i64,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::ReserveAdmission {
            reservation_id: batch.consumption.reservation_id,
            org,
            project,
            source,
            batch_id: batch.batch,
            batch_hash: *batch.hash.as_bytes(),
            slot: batch.slot.get(),
            policy_epoch: batch.policy_epoch,
            admitted_bytes: batch.consumption.admitted_bytes,
            new_canonical_series_ids: series,
            new_fields_count: 0,
        },
    }
}

fn open_control(seed: u64) -> ControlDomain<SimDisk> {
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xC1, 1), 1, 1, id(0xC0, CONTROL_GROUP_ID)),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 16 * 512,
        initial_layout: None,
    };
    ControlDomain::create(sim_disk(seed), Path::new("ctl"), cfg).expect("create control")
}

// obligation: D12-2 kind=production
#[test]
fn a_low_priority_admission_is_denied_at_90_and_a_metric_is_not() {
    let org = id(0x01, 1);
    let project = id(0x02, 1);
    let source = id(0x03, 1);
    let producer = id(0x04, 1);
    let s = slot(3);

    let mut ctl = open_control(21901);
    let meter = Arc::new(SimPressureMeter::from_percent(1_000_000, 82));
    let st = ctl.attach_pressure_tracker(PressureTracker::new(meter.clone()));
    assert_eq!(st.class, PressureClass::Warn);

    // At 80..89% (Warn), even low-priority reservations are admitted.
    let span_warn_res = id(0xA1, 1);
    let span_warn = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        1,
        span_warn_res,
        &[Signal::Span],
    );
    let (out, _) = ctl
        .commit_telemetry_reservation(
            reserve_cmd(id(0xD1, 1), org, project, source, &span_warn, Vec::new()),
            &[Signal::Span],
            ADMITTED_NS as i64,
            1,
        )
        .expect("span allowed at Warn (82%)");
    assert!(matches!(out, Outcome::Applied(_)));

    // Move to 90% -> DenyLow.
    meter.set_used_percent(90);
    let st_90 = ctl.sample_pressure().expect("status");
    assert_eq!(st_90.class, PressureClass::DenyLow);
    assert_eq!(st_90.intake_loss, IntakeLoss::LowPriorityDenied);

    let quota_bytes_before = ctl
        .state()
        .quotas()
        .get(QuotaTarget::Org { org })
        .map_or(0, |q| q.bytes_used);

    // Every PR-11 low-priority signal (replay_chunk, profile_chunk, span) and mixed batches
    // containing one are denied BEFORE WAL append or quota charge.
    for (idx, sigs) in [
        vec![Signal::ReplayChunk],
        vec![Signal::ProfileChunk],
        vec![Signal::Span],
        vec![Signal::Metric, Signal::Span],
    ]
    .into_iter()
    .enumerate()
    {
        let n = 10 + idx as u64;
        let res_id = id(0xA2, n);
        let b = make_signal_batch(org, project, source, producer, s, n, res_id, &sigs);
        let err = ctl
            .commit_telemetry_reservation(
                reserve_cmd(id(0xD2, n), org, project, source, &b, Vec::new()),
                &sigs,
                ADMITTED_NS as i64,
                1,
            )
            .expect_err("low-priority must be denied at 90%");
        let expected_sig = sigs
            .iter()
            .copied()
            .find(|s| matches!(s, Signal::ReplayChunk | Signal::ProfileChunk | Signal::Span))
            .unwrap();
        assert!(
            matches!(
                err,
                ControlStoreError::Pressure(PressureRefusal::LowPriorityDenied {
                    class: PressureClass::DenyLow,
                    signal,
                    ..
                }) if signal == expected_sig
            ),
            "unexpected error for {sigs:?}: {err:?}"
        );
        assert_eq!(err.to_fault().code(), Code::Unavailable);
        assert!(err.to_fault().retryable());
        assert!(
            ctl.state().reservations().get(res_id).is_none(),
            "denied reservation must not be persisted"
        );
    }
    let quota_bytes_after_denials = ctl
        .state()
        .quotas()
        .get(QuotaTarget::Org { org })
        .map_or(0, |q| q.bytes_used);
    assert_eq!(
        quota_bytes_after_denials, quota_bytes_before,
        "denied low-priority reservations must not charge quota"
    );

    // Empty signal list is rejected (must never silently bypass 90% DenyLow gating).
    let empty_sig_batch = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        29,
        id(0xA2, 29),
        &[Signal::Span],
    );
    assert!(matches!(
        ctl.commit_telemetry_reservation(
            reserve_cmd(
                id(0xD2, 29),
                org,
                project,
                source,
                &empty_sig_batch,
                Vec::new(),
            ),
            &[],
            ADMITTED_NS as i64,
            1,
        ),
        Err(ControlStoreError::Command(CommandError::InvalidField(_)))
    ));

    // Every standard telemetry signal (starting with Metric) is NOT denied at 90%.
    for (idx, sig) in [
        Signal::Metric,
        Signal::Log,
        Signal::Error,
        Signal::JobAttempt,
        Signal::Capability,
        Signal::Loss,
        Signal::Condition,
    ]
    .into_iter()
    .enumerate()
    {
        let n = 30 + idx as u64;
        let res_id = id(0xA3, n);
        let b = make_signal_batch(org, project, source, producer, s, n, res_id, &[sig]);
        let series = if sig == Signal::Metric {
            vec![canonical_series_id(org, project, &b.records[0].owner_key)]
        } else {
            Vec::new()
        };
        let (out, _) = ctl
            .commit_telemetry_reservation(
                reserve_cmd(id(0xD3, n), org, project, source, &b, series.clone()),
                &[sig],
                ADMITTED_NS as i64,
                1,
            )
            .expect("standard telemetry allowed at 90%");
        assert!(matches!(out, Outcome::Applied(_)), "{sig:?}");

        // Pre-proposal validation with pressure also allows Metric and standard telemetry at 90%.
        let read_idx = ctl.state().applied_index();
        let mut prop_tracker = PressureTracker::new(meter.clone());
        prop_tracker.sample();
        let validated = validate_reservation_for_proposal_with_pressure(
            ctl.state(),
            read_idx,
            &b,
            &series,
            &mut prop_tracker,
        )
        .expect("proposal validation passes for standard telemetry at 90%");
        assert_eq!(validated.reservation_id, res_id);
    }

    // Also verify pre-proposal validation rejects a pre-reserved span batch if pressure rose to 90%
    // between reservation and proposal!
    {
        let read_idx = ctl.state().applied_index();
        let mut prop_tracker = PressureTracker::new(meter.clone());
        prop_tracker.sample();
        let err = validate_reservation_for_proposal_with_pressure(
            ctl.state(),
            read_idx,
            &span_warn,
            &[],
            &mut prop_tracker,
        )
        .expect_err("pre-reserved span must still be blocked at proposal under DenyLow");
        assert!(matches!(
            err,
            ReservationPressureError::Pressure(PressureRefusal::LowPriorityDenied {
                class: PressureClass::DenyLow,
                signal: Signal::Span,
                ..
            })
        ));
    }

    // Hysteresis: dropping to 89% keeps DenyLow (span denied, metric allowed); dropping to 88%
    // exits DenyLow to Warn so span is admitted again.
    meter.set_used_percent(89);
    let span_89 = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        50,
        id(0xA4, 50),
        &[Signal::Span],
    );
    assert!(matches!(
        ctl.commit_telemetry_reservation(
            reserve_cmd(id(0xD4, 50), org, project, source, &span_89, Vec::new()),
            &[Signal::Span],
            ADMITTED_NS as i64,
            1,
        ),
        Err(ControlStoreError::Pressure(
            PressureRefusal::LowPriorityDenied { .. }
        ))
    ));

    meter.set_used_percent(88);
    let span_88 = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        51,
        id(0xA4, 51),
        &[Signal::Span],
    );
    let (out_88, _) = ctl
        .commit_telemetry_reservation(
            reserve_cmd(id(0xD4, 51), org, project, source, &span_88, Vec::new()),
            &[Signal::Span],
            ADMITTED_NS as i64,
            1,
        )
        .expect("88% exits DenyLow into Warn, admitting span");
    assert!(matches!(out_88, Outcome::Applied(_)));
    assert_eq!(ctl.pressure_status().unwrap().class, PressureClass::Warn);

    // At 95% (DenyAll), metrics are denied too — both via commit_telemetry_reservation and raw commit_command.
    meter.set_used_percent(95);
    let m_95 = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        60,
        id(0xA5, 60),
        &[Signal::Metric],
    );
    assert!(matches!(
        ctl.commit_telemetry_reservation(
            reserve_cmd(id(0xD5, 60), org, project, source, &m_95, Vec::new()),
            &[Signal::Metric],
            ADMITTED_NS as i64,
            1,
        ),
        Err(ControlStoreError::Pressure(
            PressureRefusal::AllTelemetryDenied {
                class: PressureClass::DenyAll,
                ..
            }
        ))
    ));
    let m_95_raw = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        61,
        id(0xA5, 61),
        &[Signal::Metric],
    );
    assert!(matches!(
        ctl.commit_command(
            reserve_cmd(id(0xD5, 61), org, project, source, &m_95_raw, Vec::new()),
            ADMITTED_NS as i64,
            1,
        ),
        Err(ControlStoreError::Pressure(
            PressureRefusal::AllTelemetryDenied {
                class: PressureClass::DenyAll,
                ..
            }
        ))
    ));

    // Mixed commit_batch([PutBookRecord, ReserveAdmission]) is denied at DenyAll (AllTelemetryDenied),
    // AND below DenyAll still enforces ReserveExhausted when available_bytes < batch_bytes!
    let mixed_res = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        62,
        id(0xA5, 62),
        &[Signal::Metric],
    );
    let book_cmd_62 = Command {
        id: id(0xF5, 62),
        issued_at_ns: ADMITTED_NS as i64,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org,
            book_id: id(0xF6, 62),
            value: vec![0x77; 32],
        },
    };
    let res_cmd_62 = reserve_cmd(id(0xD5, 62), org, project, source, &mixed_res, Vec::new());
    assert!(matches!(
        ctl.commit_batch(
            vec![book_cmd_62.clone(), res_cmd_62.clone()],
            ADMITTED_NS as i64,
            1,
        ),
        Err(ControlStoreError::Pressure(
            PressureRefusal::AllTelemetryDenied {
                class: PressureClass::DenyAll,
                ..
            }
        ))
    ));

    // Exact reserve boundary: available_bytes == payload_len - 1 is denied; available_bytes == payload_len succeeds.
    let probe_cmd = Command {
        id: id(0xF5, 63),
        issued_at_ns: ADMITTED_NS as i64,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org,
            book_id: id(0xF6, 63),
            value: vec![0x99; 40],
        },
    };
    let expected_entry = ControlEntry {
        admission_seq: ctl.state().last_admission_seq() + 1,
        admitted_at_ns: (ADMITTED_NS as i64).max(ctl.state().last_admitted_at_ns()),
        term: 1,
        index: ctl.state().applied_index() + 1,
        command: probe_cmd.clone(),
    };
    let exact_len = expected_entry.encode().expect("encode").len() as u64;
    meter.set_space(1_000_000, exact_len - 1);
    assert_eq!(
        ctl.commit_command(probe_cmd.clone(), ADMITTED_NS as i64, 1)
            .expect_err("payload_len - 1 must fail with ReserveExhausted"),
        ControlStoreError::Pressure(PressureRefusal::ReserveExhausted {
            available_bytes: exact_len - 1,
            required_bytes: exact_len,
        })
    );
    meter.set_space(1_000_000, exact_len);
    let (ok_exact, _) = ctl
        .commit_command(probe_cmd, ADMITTED_NS as i64, 1)
        .expect("available_bytes == payload_len must succeed");
    assert!(matches!(ok_exact, Outcome::Applied(_)));

    // Below DenyAll on a tiny volume where available_bytes < batch_bytes, mixed commit_batch still
    // enforces ReserveExhausted on the reserved command.
    meter.set_space(200, 100); // 50% (Normal), but only 100 bytes free < mixed batch bytes
    assert!(matches!(
        ctl.commit_batch(vec![book_cmd_62, res_cmd_62], ADMITTED_NS as i64, 1),
        Err(ControlStoreError::Pressure(
            PressureRefusal::ReserveExhausted {
                available_bytes: 100,
                ..
            }
        ))
    ));
}

fn sim_reserve_pressure(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("reserve-pressure").rng();
    let seed_u64 = rng.next_u64();
    let org = id(0x11, 1);
    let project = id(0x12, 1);
    let source = id(0x13, 1);
    let producer = id(0x14, 1);
    let principal = id(0x15, 1);
    let s = slot((rng.next_u64() % 64) as u16);

    // Total simulated volume: 100_000 bytes -> 5% reserve = 5_000 bytes (available <= 5_000 at 95%+).
    let total_bytes = 100_000u64;
    let meter = Arc::new(SimPressureMeter::from_percent(total_bytes, 40));

    // Open real single-voter data Engine + real ControlDomain sharing the node's pressure meter.
    let disk = SharedDisk::new(sim_disk(seed_u64 ^ 0x1111));
    let probe_state = ProbeState::new();
    let clock = Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)));
    let disk_clone = disk.clone();
    let probe_clone = probe_state.clone();
    let mut pcfg = PressureConfig::new(meter.clone());
    pcfg.poll_interval = Duration::ZERO;
    let engine = Engine::open_with_pressure(
        EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| Probe::new(disk_clone.clone(), probe_clone.clone())),
            clock: clock.clone(),
            slots: vec![s],
            limits: Limits {
                loops: 1,
                wal_workers: 1,
                meta_workers: 1,
                read_workers: 1,
                max_ops: 64,
                max_bytes: 8 << 20,
                max_reads: 32,
                segment_bytes: 16 * 512,
                cut_commands: u64::MAX,
            },
            incarnation: 1,
            crash: SharedCrash::none(),
            reads: ReadLimits::default(),
            erase_guard: Arc::new(NoGuard),
            on_reply: None,
        },
        pcfg,
    )
    .map_err(|e| format!("open engine: {e}"))?;

    let mut ctl = open_control(seed_u64 ^ 0x2222);
    ctl.attach_pressure_tracker(PressureTracker::new(meter.clone()));

    let scope = scope_for(org, project, source);

    // Step 1: Under normal usage (40%), reserve & admit a baseline telemetry batch so we have a
    // durable historical receipt to look up later under 95% disk pressure.
    let base_res = id(0xA1, 1);
    let base_batch = make_signal_batch(
        org,
        project,
        source,
        producer,
        s,
        1,
        base_res,
        &[Signal::Metric],
    );
    let (res_out, _) = ctl
        .commit_telemetry_reservation(
            reserve_cmd(id(0xD1, 1), org, project, source, &base_batch, Vec::new()),
            &[Signal::Metric],
            ADMITTED_NS as i64,
            1,
        )
        .map_err(|e| format!("baseline reserve: {e}"))?;
    if !matches!(res_out, Outcome::Applied(_)) {
        return Err(format!("baseline reserve not applied: {res_out:?}"));
    }
    let base_receipt = match engine.append(&Ctx::background(), &scope, &base_batch) {
        Outcome::Applied(r) => r,
        other => return Err(format!("baseline append failed: {other:?}")),
    };
    let lookup_req = ReceiptRequest {
        project,
        source,
        producer,
        slot: s,
        batch: base_batch.batch,
        original_hash: base_batch.hash,
    };

    // Optional seeded meter-failure drill before 95%: verify fail-closed DenyLow + unready + recovery.
    if rng.next_u64().is_multiple_of(2) {
        meter.fail_next(MeterError::Injected);
        let st_fail = engine.sample_pressure().ok_or("missing status")?;
        if st_fail.class != PressureClass::DenyLow
            || !st_fail.meter_failed
            || st_fail.usage.is_some()
            || engine.readiness()
                != (Readiness::Unready {
                    domains: Vec::new(),
                    reason: UnreadyReason::PressureMeterFailed,
                })
        {
            return Err(format!("meter failure did not fail closed: {st_fail:?}"));
        }
        // Recover on next sample.
        let st_rec = engine.sample_pressure().ok_or("missing status")?;
        if st_rec.meter_failed || engine.readiness() != Readiness::Ready {
            return Err(format!("meter did not recover cleanly: {st_rec:?}"));
        }
    }

    // Step 2: Enter 95% disk usage (3_000..4_999 bytes of reserved capacity remaining).
    let initial_reserve = 3_000 + (rng.next_u64() % 2_000);
    meter.set_space(total_bytes, initial_reserve);
    let st_ctl = ctl.sample_pressure().ok_or("ctl pressure")?;
    let st_eng = engine.sample_pressure().ok_or("eng pressure")?;
    if st_ctl.class != PressureClass::DenyAll || st_eng.class != PressureClass::DenyAll {
        return Err(format!(
            "expected DenyAll at 95%+, got ctl={:?} eng={:?}",
            st_ctl.class, st_eng.class
        ));
    }

    // Step 3: While at 95%+, ALL telemetry reservations AND telemetry appends are denied, while
    // control writes, audit writes, and historical receipt lookups continue until reserve is exhausted!
    let mut control_commits = 0u64;
    let mut audit_commits = 0u64;
    let mut receipt_lookups = 0u64;
    let mut seq = 100u64;

    loop {
        seq += 1;
        // Telemetry reservation MUST be denied at 95%+.
        let tel_sig = Signal::ALL[(seq as usize) % Signal::ALL.len()];
        let tel_batch = make_signal_batch(
            org,
            project,
            source,
            producer,
            s,
            seq,
            id(0xA9, seq),
            &[tel_sig],
        );
        match ctl.commit_telemetry_reservation(
            reserve_cmd(id(0xD9, seq), org, project, source, &tel_batch, Vec::new()),
            &[tel_sig],
            ADMITTED_NS as i64 + seq as i64,
            1,
        ) {
            Err(ControlStoreError::Pressure(PressureRefusal::AllTelemetryDenied {
                class: PressureClass::DenyAll,
                ..
            })) => {}
            other => {
                engine.close().ok();
                return Err(format!(
                    "telemetry reservation {tel_sig:?} was not hard-denied at 95%+: {other:?}"
                ));
            }
        }
        // Data-plane telemetry append MUST also be denied at 95%+.
        match engine.append(&Ctx::background(), &scope, &tel_batch) {
            Outcome::NotCommitted(f)
                if f.fault().code() == Code::Unavailable && f.fault().retryable() => {}
            other => {
                engine.close().ok();
                return Err(format!("telemetry append not denied at 95%+: {other:?}"));
            }
        }

        // Historical receipt lookup (read-only reserved traffic) MUST continue working!
        let got_receipt = engine
            .lookup_receipt(&Ctx::background(), &scope, &lookup_req)
            .map_err(|e| format!("receipt lookup failed under 95% pressure: {e}"))?;
        if got_receipt != base_receipt {
            engine.close().ok();
            return Err("receipt lookup returned mismatched receipt".to_owned());
        }
        receipt_lookups += 1;

        // Alternate control book commit and audit ledger commit until reserve is exhausted.
        let is_audit = seq.is_multiple_of(2);
        let cmd = if is_audit {
            Command {
                id: id(0xE1, seq),
                issued_at_ns: ADMITTED_NS as i64 + seq as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::Audit {
                    audit_id: id(0xE2, seq),
                    principal,
                    org,
                    action: AuditAction::ElevatedRead,
                    target_id: org,
                    policy_epoch: 1,
                    outcome_code: 0,
                    request_id: id(0xE3, seq),
                    reason: "pressure-reserve-audit".to_owned(),
                },
            }
        } else {
            Command {
                id: id(0xF1, seq),
                issued_at_ns: ADMITTED_NS as i64 + seq as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: id(0xF2, seq),
                    value: vec![0x33u8; 64],
                },
            }
        };

        let before_avail = meter.current_space().available_bytes;
        match ctl.commit_command(cmd, ADMITTED_NS as i64 + seq as i64, 1) {
            Ok((Outcome::Applied(_), _)) => {
                if is_audit {
                    audit_commits += 1;
                } else {
                    control_commits += 1;
                }
                // Account for the reserved space consumed on the volume by this durable commit.
                let charge = 400 + (rng.next_u64() % 200);
                meter.consume_saturating(charge);
                if before_avail == 0 {
                    engine.close().ok();
                    return Err("commit succeeded with 0 available reserve bytes".to_owned());
                }
            }
            Err(ControlStoreError::Pressure(PressureRefusal::ReserveExhausted {
                available_bytes,
                required_bytes,
            })) => {
                if available_bytes >= required_bytes {
                    engine.close().ok();
                    return Err(format!(
                        "ReserveExhausted returned with available={available_bytes} >= required={required_bytes}"
                    ));
                }
                break;
            }
            other => {
                engine.close().ok();
                return Err(format!(
                    "unexpected control commit result under reserve: {other:?}"
                ));
            }
        }

        if seq > 250 {
            engine.close().ok();
            return Err("reserve never exhausted within 150 steps".to_owned());
        }
    }

    if control_commits == 0 || audit_commits == 0 || receipt_lookups == 0 {
        engine.close().ok();
        return Err(format!(
            "expected control, audit, and receipt lookups to continue under 95% pressure: ctl={control_commits} audit={audit_commits} receipts={receipt_lookups}"
        ));
    }

    // Even after write reserve exhaustion, read-only historical receipt lookups still succeed.
    let final_receipt = engine
        .lookup_receipt(&Ctx::background(), &scope, &lookup_req)
        .map_err(|e| format!("post-exhaustion receipt lookup failed: {e}"))?;
    if final_receipt != base_receipt {
        engine.close().ok();
        return Err("post-exhaustion receipt mismatch".to_owned());
    }

    let final_ctl_status = ctl.pressure_status().ok_or("final ctl status")?;
    if final_ctl_status.counters.all_telemetry_denied == 0
        || final_ctl_status.counters.reserved_admitted < (control_commits + audit_commits)
        || final_ctl_status.counters.reserved_denied == 0
    {
        engine.close().ok();
        return Err(format!(
            "unexpected final pressure counters: {final_ctl_status:?}"
        ));
    }

    engine.close().ok();
    Ok(())
}

// obligation: D12-2, D12-15 kind=sim suite=pressure-sim
#[test]
fn at_95_telemetry_is_denied_and_control_audit_and_receipt_lookups_continue_until_the_reserve_is_exhausted()
 {
    let suite = Suite::new(PRESSURE_SIM_SUITE, sim_reserve_pressure);
    sim::evidence(&suite, 0..16);
}
