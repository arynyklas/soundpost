//! Disk pressure classes, 2-point hysteresis, fail-closed meter policy, visible typed statuses,
//! retention preservation, production `statvfs` metering, and full-disk fsync latching
//! (`plan2` Task 2.19; D112 PR-11, obligations `D12-2`, `D12-16`, `D7.1-13`).

mod group_support;
mod read_support;

use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use group_support::*;
use read_support::*;
use sp_durablefs::{LinuxPressureMeter, statvfs_space};
use sp_model::{Code, NormalizedBatch, Outcome, Payload, Record, RouteSlot, Signal, Value};
use sp_sim::{Clock, DiskSpace, MeterError, SimPressureMeter};
use sp_storage::deny::DeletePredicate;
use sp_storage::engine::{DomainName, Engine, PressureConfig, Readiness, UnreadyReason};
use sp_storage::pressure::{
    AdmissionDecision, AdmissionPriority, DENY_ALL_ENTER_PCT, DENY_ALL_EXIT_PCT,
    DENY_LOW_ENTER_PCT, DENY_LOW_EXIT_PCT, IntakeLoss, PressureClass, PressureRefusal,
    PressureTracker, WARN_ENTER_PCT, WARN_EXIT_PCT, is_low_priority_signal, signal_priority,
};

fn signal_batch(
    t: &Tenant,
    s: RouteSlot,
    batch_no: u64,
    kind: Signal,
    retain_until_ns: u64,
) -> NormalizedBatch {
    let mut owner_key = Vec::new();
    for nonce in 0u64..100_000 {
        owner_key = format!("sig-{}-{nonce}", kind.as_str()).into_bytes();
        if RouteSlot::owner(&t.org, &t.project, kind, &owner_key) == s {
            break;
        }
    }
    let payload = match kind {
        Signal::Metric => Payload::Sample(Value::Count(batch_no)),
        _ => Payload::Body(format!("payload-{batch_no}").into_bytes()),
    };
    let rec = Record {
        kind,
        owner_key,
        time_ns: (batch_no as i64) * 100,
        admitted_ns: ADMITTED,
        retain_until_ns,
        payload,
    };
    batch(t, s, batch_no, batch_no, vec![rec])
}

// obligation: D12-2 kind=production
#[test]
fn the_classes_start_at_80_90_and_95_percent_with_hysteresis() {
    assert_eq!((WARN_ENTER_PCT, WARN_EXIT_PCT), (80, 78));
    assert_eq!((DENY_LOW_ENTER_PCT, DENY_LOW_EXIT_PCT), (90, 88));
    assert_eq!((DENY_ALL_ENTER_PCT, DENY_ALL_EXIT_PCT), (95, 93));

    // Exhaustive signal classification check against PR-11.
    for sig in Signal::ALL {
        let expected_low = matches!(
            sig,
            Signal::ReplayChunk | Signal::ProfileChunk | Signal::Span
        );
        assert_eq!(is_low_priority_signal(sig), expected_low, "{sig:?}");
        assert_eq!(
            signal_priority(sig),
            if expected_low {
                AdmissionPriority::LowPriorityTelemetry
            } else {
                AdmissionPriority::StandardTelemetry
            }
        );
    }

    // Use 10_000 bytes so 1 byte == 1 basis point (0.01%) for exact boundary checks.
    let total = 10_000u64;
    let meter = Arc::new(SimPressureMeter::from_used(total, 0));
    let mut tracker = PressureTracker::new(meter.clone());

    // Below 80%: Normal (including 79.99%).
    meter.set_used_bps(7999);
    assert_eq!(tracker.sample().class, PressureClass::Normal);

    // At 80.00%: enters Warn.
    meter.set_used_bps(8000);
    assert_eq!(tracker.sample().class, PressureClass::Warn);

    // 2-point hysteresis band for Warn: 79.00% and 78.01% stay Warn; 78.00% exits to Normal.
    meter.set_used_bps(7900);
    assert_eq!(tracker.sample().class, PressureClass::Warn);
    meter.set_used_bps(7801);
    assert_eq!(tracker.sample().class, PressureClass::Warn);
    meter.set_used_bps(7800);
    assert_eq!(tracker.sample().class, PressureClass::Normal);

    // Rising back into Warn then DenyLow (89.99% stays Warn, 90.00% enters DenyLow).
    meter.set_used_bps(8000);
    assert_eq!(tracker.sample().class, PressureClass::Warn);
    meter.set_used_bps(8999);
    assert_eq!(tracker.sample().class, PressureClass::Warn);
    meter.set_used_bps(9000);
    assert_eq!(tracker.sample().class, PressureClass::DenyLow);

    // 2-point hysteresis band for DenyLow: 89.00% and 88.01% stay DenyLow; 88.00% exits to Warn.
    meter.set_used_bps(8900);
    assert_eq!(tracker.sample().class, PressureClass::DenyLow);
    meter.set_used_bps(8801);
    assert_eq!(tracker.sample().class, PressureClass::DenyLow);
    meter.set_used_bps(8800);
    assert_eq!(tracker.sample().class, PressureClass::Warn);

    // Entering DenyAll: 94.99% enters DenyLow, 95.00% enters DenyAll.
    meter.set_used_bps(9499);
    assert_eq!(tracker.sample().class, PressureClass::DenyLow);
    meter.set_used_bps(9500);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);

    // 2-point hysteresis band for DenyAll: 94.00% and 93.01% stay DenyAll; 93.00% exits to DenyLow.
    meter.set_used_bps(9400);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);
    meter.set_used_bps(9301);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);
    meter.set_used_bps(9300);
    assert_eq!(tracker.sample().class, PressureClass::DenyLow);

    // Multi-band direct jump from Normal -> DenyAll, and multi-band step-down from DenyAll:
    meter.set_used_bps(5000);
    assert_eq!(tracker.sample().class, PressureClass::Normal);
    meter.set_used_bps(9600);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);

    // Drop directly from DenyAll to 89.00% (<= 93%, > 88%) -> lands in DenyLow.
    meter.set_used_bps(8900);
    assert_eq!(tracker.sample().class, PressureClass::DenyLow);

    // Back to DenyAll, then drop directly to 88.00% (<= 93%, <= 88%, > 78%) -> lands in Warn.
    meter.set_used_bps(9500);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);
    meter.set_used_bps(8800);
    assert_eq!(tracker.sample().class, PressureClass::Warn);

    // Back to DenyAll, then drop directly to 78.01% (> 78%) -> lands in Warn.
    meter.set_used_bps(9500);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);
    meter.set_used_bps(7801);
    assert_eq!(tracker.sample().class, PressureClass::Warn);

    // Back to DenyAll, then drop directly to 78.00% (<= 78%) -> lands in Normal.
    meter.set_used_bps(9500);
    assert_eq!(tracker.sample().class, PressureClass::DenyAll);
    meter.set_used_bps(7800);
    assert_eq!(tracker.sample().class, PressureClass::Normal);

    // Prime total_bytes = 997 (not divisible by 100): exact integer cross-multiplication hits
    // every single enter/exit boundary without float rounding error!
    //   78% of 997 = 777.66 (777 <= 78%, 778 > 78%)
    //   80% of 997 = 797.60 (797 <  80%, 798 >= 80%)
    //   88% of 997 = 877.36 (877 <= 88%, 878 > 88%)
    //   90% of 997 = 897.30 (897 <  90%, 898 >= 90%)
    //   93% of 997 = 927.21 (927 <= 93%, 928 > 93%)
    //   95% of 997 = 947.15 (947 <  95%, 948 >= 95%)
    let mut prime = PressureTracker::manual();
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 797)).class,
        PressureClass::Normal
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 798)).class,
        PressureClass::Warn
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 778)).class,
        PressureClass::Warn
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 777)).class,
        PressureClass::Normal
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 897)).class,
        PressureClass::Warn
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 898)).class,
        PressureClass::DenyLow
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 878)).class,
        PressureClass::DenyLow
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 877)).class,
        PressureClass::Warn
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 947)).class,
        PressureClass::DenyLow
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 948)).class,
        PressureClass::DenyAll
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 928)).class,
        PressureClass::DenyAll
    );
    assert_eq!(
        prime.observe(DiskSpace::from_used(997, 927)).class,
        PressureClass::DenyLow
    );

    // Exact reserve boundary: available_bytes == required_bytes is allowed; required_bytes - 1 is denied.
    let _ = prime.observe(DiskSpace::new(997, 49));
    assert_eq!(
        prime.evaluate_reserved(49),
        AdmissionDecision::Allow {
            class: PressureClass::DenyAll,
            warning: true,
        }
    );
    assert_eq!(
        prime.evaluate_reserved(50),
        AdmissionDecision::Deny(PressureRefusal::ReserveExhausted {
            available_bytes: 49,
            required_bytes: 50,
        })
    );

    // Multi-petabyte / near-u64::MAX filesystem sizes never overflow integer cross-multiplication.
    let huge_total = u64::MAX - 100;
    let huge_avail_5pct = huge_total / 20; // ~5% free => ~95% used
    let mut huge_tracker = PressureTracker::manual();
    let st_huge = huge_tracker.observe(Ok(DiskSpace {
        total_bytes: huge_total,
        available_bytes: huge_avail_5pct,
    }));
    assert_eq!(st_huge.class, PressureClass::DenyAll);
    assert!(st_huge.reserve_bytes > 0);
    let st_huge_ok = huge_tracker.observe(Ok(DiskSpace {
        total_bytes: huge_total,
        available_bytes: huge_total / 2,
    }));
    assert_eq!(st_huge_ok.class, PressureClass::Normal);

    // Production Linux `statvfs` meter via `rustix` on a real directory.
    #[cfg(target_os = "linux")]
    {
        let dir = std::env::temp_dir().join(format!("sp-pressure-statvfs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create tmpdir");
        let space = statvfs_space(&dir).expect("linux statvfs succeeds");
        assert!(space.total_bytes > 0);
        assert!(space.available_bytes <= space.total_bytes);
        let linux_meter = Arc::new(LinuxPressureMeter::new(&dir));
        let mut linux_tracker = PressureTracker::new(linux_meter);
        let st = linux_tracker.sample();
        assert!(!st.meter_failed);
        assert_eq!(st.usage, Some(space));
        assert!(st.reserve_bytes > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// obligation: D12-2, D12-16 kind=production
#[test]
fn a_failing_meter_treats_first_failure_as_90_percent_class_and_marks_the_node_unready() {
    let rig = Rig::new(2191);
    let t = Tenant::new();
    let s = slot(5);
    let meter = Arc::new(SimPressureMeter::from_percent(100_000, 40));
    let mut pcfg = PressureConfig::new(meter.clone());
    pcfg.poll_interval = Duration::ZERO;
    let engine = Engine::open_with_pressure(rig.config(&[5], limits(), 1), pcfg).expect("open");

    assert_eq!(engine.readiness(), Readiness::Ready);
    let initial = engine.pressure_status().expect("pressure status");
    assert_eq!(initial.class, PressureClass::Normal);
    assert!(!initial.meter_failed);
    assert!(initial.usage.is_some());

    // Very first meter failure: MUST NOT persist the prior 40% safe reading; MUST enter DenyLow
    // (90% class) immediately and mark the node unready.
    meter.set_failing(Some(MeterError::Io));
    let failed = engine.sample_pressure().expect("sampled");
    assert_eq!(failed.class, PressureClass::DenyLow);
    assert!(failed.meter_failed);
    assert_eq!(failed.last_error, Some(MeterError::Io));
    assert_eq!(
        failed.usage, None,
        "a failing meter must never persist a false safe reading"
    );
    assert_eq!(failed.used_bps, None);
    assert_eq!(failed.used_percent, None);
    assert_eq!(failed.intake_loss, IntakeLoss::LowPriorityDenied);
    assert_eq!(failed.counters.meter_failures, 1);
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );

    // At 90% class (due to meter failure), low-priority signals are denied and metrics still pass.
    for (idx, sig) in [Signal::ReplayChunk, Signal::ProfileChunk, Signal::Span]
        .into_iter()
        .enumerate()
    {
        let b = signal_batch(&t, s, 10 + idx as u64, sig, RETAIN);
        match engine.append(&ctx(), &t.scope(), &b) {
            Outcome::NotCommitted(f) => {
                assert_eq!(f.fault().code(), Code::Unavailable);
                assert!(f.fault().retryable());
            }
            other => {
                panic!("low-priority {sig:?} should be denied on meter failure, got {other:?}")
            }
        }
        assert!(matches!(
            engine.last_pressure_refusal(),
            Some(PressureRefusal::LowPriorityDenied {
                class: PressureClass::DenyLow,
                signal,
                used_bps: None,
                meter_failed: true,
            }) if signal == sig
        ));
    }
    let metric_ok = signal_batch(&t, s, 20, Signal::Metric, RETAIN);
    let _ = applied(engine.append(&ctx(), &t.scope(), &metric_ok));

    // Recover the meter at 96% (DenyAll), then fail the meter again: MUST NOT downgrade a known
    // DenyAll to DenyLow, while still marking unready and clearing usage!
    meter.set_failing(None);
    meter.set_used_percent(96);
    let at_96 = engine.sample_pressure().expect("sampled");
    assert_eq!(at_96.class, PressureClass::DenyAll);
    assert!(!at_96.meter_failed);
    assert_eq!(engine.readiness(), Readiness::Ready);

    meter.set_failing(Some(MeterError::Unavailable));
    let failed_at_96 = engine.sample_pressure().expect("sampled");
    assert_eq!(
        failed_at_96.class,
        PressureClass::DenyAll,
        "meter failure must not downgrade an active DenyAll class"
    );
    assert!(failed_at_96.meter_failed);
    assert_eq!(failed_at_96.usage, None);
    assert_eq!(failed_at_96.intake_loss, IntakeLoss::AllTelemetryDenied);
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );

    // Invalid reading (total_bytes == 0 or available > total) also fails closed as meter failure.
    meter.set_failing(None);
    meter.set_space(0, 0);
    let invalid = engine.sample_pressure().expect("sampled");
    assert!(invalid.meter_failed);
    assert_eq!(invalid.last_error, Some(MeterError::InvalidReading));
    assert_eq!(invalid.usage, None);
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );

    // Recovery on a fresh valid reading below 78% returns to Normal and Ready.
    meter.set_space(100_000, 50_000);
    let recovered = engine.sample_pressure().expect("sampled");
    assert_eq!(recovered.class, PressureClass::Normal);
    assert!(!recovered.meter_failed);
    assert_eq!(recovered.last_error, None);
    assert_eq!(
        recovered.usage,
        Some(DiskSpace {
            total_bytes: 100_000,
            available_bytes: 50_000
        })
    );
    assert_eq!(engine.readiness(), Readiness::Ready);

    // Real Linux statvfs on a non-existent path fails closed immediately on first probe.
    #[cfg(target_os = "linux")]
    {
        let missing = std::env::temp_dir().join(format!(
            "sp-nonexistent-pressure-path-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&missing);
        let linux_bad = Arc::new(LinuxPressureMeter::new(&missing));
        let mut tracker = PressureTracker::new(linux_bad);
        let st = tracker.sample();
        assert_eq!(st.class, PressureClass::DenyLow);
        assert!(st.meter_failed);
        assert_eq!(st.last_error, Some(MeterError::Io));
        assert!(st.is_node_unready());
    }

    // Opening an Engine whose meter is ALREADY failing on the very first probe starts unready at DenyLow.
    let rig_broken = Rig::new(2194);
    let broken_meter = Arc::new(SimPressureMeter::from_percent(100_000, 10));
    broken_meter.set_failing(Some(MeterError::Io));
    let broken_engine = Engine::open_with_pressure(
        rig_broken.config(&[6], limits(), 1),
        PressureConfig::new(broken_meter),
    )
    .expect("open with failing meter");
    assert_eq!(
        broken_engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );
    let broken_st = broken_engine.pressure_status().expect("status");
    assert_eq!(broken_st.class, PressureClass::DenyLow);
    assert!(broken_st.meter_failed);
    assert_eq!(broken_st.usage, None);
    broken_engine.close().ok();

    // Background `sp-pressure` thread with poll_interval > Duration::ZERO flips Engine::readiness()
    // purely on advancing SimClock without any caller calling sample_pressure() or append()!
    let rig_bg = Rig::new(2195);
    let bg_meter = Arc::new(SimPressureMeter::from_percent(100_000, 35));
    let mut bg_cfg = PressureConfig::new(bg_meter.clone());
    bg_cfg.poll_interval = Duration::from_secs(1);
    let bg_engine =
        Engine::open_with_pressure(rig_bg.config(&[8], limits(), 1), bg_cfg).expect("open bg");
    assert_eq!(bg_engine.readiness(), Readiness::Ready);
    let samples_at_open = bg_meter.sample_count();
    bg_meter.set_failing(Some(MeterError::Io));
    // Advance SimClock past poll_interval and wait for the background `sp-pressure` thread to poll.
    let next_mono = rig_bg.clock.now_mono().plus(Duration::from_secs(2));
    rig_bg.clock.advance_to(next_mono);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while bg_engine.readiness() == Readiness::Ready && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(bg_meter.sample_count() > samples_at_open);
    assert_eq!(
        bg_engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );
    assert_eq!(
        bg_engine.pressure_status().expect("bg status").class,
        PressureClass::DenyLow
    );
    bg_engine.close().ok();

    // check_telemetry_admission honors poll_interval == Duration::ZERO (freshly detects failure).
    meter.set_failing(Some(MeterError::Injected));
    let fresh_span = signal_batch(&t, s, 99, Signal::Span, RETAIN);
    assert!(matches!(
        engine.check_telemetry_admission(&fresh_span),
        AdmissionDecision::Deny(PressureRefusal::LowPriorityDenied {
            class: PressureClass::DenyLow,
            signal: Signal::Span,
            used_bps: None,
            meter_failed: true,
        })
    ));
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );

    engine.close().ok();
}

// obligation: D12-16 kind=production
#[test]
fn capacity_warnings_and_loss_of_intake_are_visible_typed_statuses() {
    let rig = Rig::new(2192);
    let t = Tenant::new();
    let s = slot(7);
    let meter = Arc::new(SimPressureMeter::from_percent(1_000_000, 50));
    let mut pcfg = PressureConfig::new(meter.clone());
    pcfg.poll_interval = Duration::ZERO;
    let engine = Engine::open_with_pressure(rig.config(&[7], limits(), 1), pcfg).expect("open");

    // Admit a baseline metric batch at Normal with explicit 30-day retention deadline.
    let retain_30d = ADMITTED + 30 * 24 * 3600 * 1_000_000_000;
    let b0 = signal_batch(&t, s, 1, Signal::Metric, retain_30d);
    let r0 = applied(engine.append(&ctx(), &t.scope(), &b0));
    assert_eq!(r0.retain_until_ns, retain_30d);
    assert_eq!(
        r0.signal_deadlines[Signal::Metric.code() as usize],
        retain_30d
    );

    let st_norm = engine.pressure_status().expect("status");
    assert_eq!(st_norm.class, PressureClass::Normal);
    assert!(!st_norm.capacity_warning);
    assert_eq!(st_norm.intake_loss, IntakeLoss::None);
    assert_eq!(st_norm.reserve_bytes, 50_000);

    // 80% -> Warn: visible capacity warning, no intake loss, retention NOT shortened.
    meter.set_used_percent(82);
    let st_warn = engine.sample_pressure().expect("status");
    assert_eq!(st_warn.class, PressureClass::Warn);
    assert!(st_warn.capacity_warning);
    assert_eq!(st_warn.intake_loss, IntakeLoss::None);
    assert_eq!(st_warn.counters.warn_entries, 1);

    let retain_90d = ADMITTED + 90 * 24 * 3600 * 1_000_000_000;
    let b1 = signal_batch(&t, s, 2, Signal::Metric, retain_90d);
    let r1 = applied(engine.append(&ctx(), &t.scope(), &b1));
    assert_eq!(
        r1.retain_until_ns, retain_90d,
        "Warn pressure must never silently shorten retention deadlines"
    );
    assert_eq!(
        r1.signal_deadlines[Signal::Metric.code() as usize],
        retain_90d
    );
    assert_eq!(r1.dedup_until_ns, b1.dedup_until_ns);

    // 90% -> DenyLow: visible low-priority intake loss + typed refusal + counter increment;
    // standard metric still admitted with untouched retention deadline.
    meter.set_used_percent(91);
    let st_low = engine.sample_pressure().expect("status");
    assert_eq!(st_low.class, PressureClass::DenyLow);
    assert!(st_low.capacity_warning);
    assert_eq!(st_low.intake_loss, IntakeLoss::LowPriorityDenied);
    assert!(st_low.has_intake_loss());
    assert_eq!(st_low.counters.deny_low_entries, 1);

    let span_batch = signal_batch(&t, s, 3, Signal::Span, retain_30d);
    assert!(matches!(
        engine.check_telemetry_admission(&span_batch),
        AdmissionDecision::Deny(PressureRefusal::LowPriorityDenied {
            class: PressureClass::DenyLow,
            signal: Signal::Span,
            ..
        })
    ));
    let out_span = engine.append(&ctx(), &t.scope(), &span_batch);
    assert!(
        matches!(out_span, Outcome::NotCommitted(f) if f.fault().code() == Code::Unavailable && f.fault().retryable())
    );

    let b2 = signal_batch(&t, s, 4, Signal::Metric, retain_90d);
    let r2 = applied(engine.append(&ctx(), &t.scope(), &b2));
    assert_eq!(
        r2.retain_until_ns, retain_90d,
        "DenyLow pressure must never silently shorten retention deadlines"
    );
    assert_eq!(
        r2.signal_deadlines[Signal::Metric.code() as usize],
        retain_90d
    );

    // 95% -> DenyAll: visible full telemetry intake loss + typed refusal + counter increment.
    meter.set_used_percent(96);
    let st_all = engine.sample_pressure().expect("status");
    assert_eq!(st_all.class, PressureClass::DenyAll);
    assert!(st_all.capacity_warning);
    assert_eq!(st_all.intake_loss, IntakeLoss::AllTelemetryDenied);
    assert!(st_all.has_intake_loss());
    assert_eq!(st_all.counters.deny_all_entries, 1);
    assert_eq!(st_all.reserve_remaining_bytes, Some(40_000));
    assert!(!st_all.reserve_exhausted);

    let b3 = signal_batch(&t, s, 5, Signal::Metric, retain_90d);
    let out_m = engine.append(&ctx(), &t.scope(), &b3);
    assert!(
        matches!(out_m, Outcome::NotCommitted(f) if f.fault().code() == Code::Unavailable && f.fault().retryable())
    );
    assert!(matches!(
        engine.last_pressure_refusal(),
        Some(PressureRefusal::AllTelemetryDenied {
            class: PressureClass::DenyAll,
            used_bps: Some(9600),
            meter_failed: false,
        })
    ));

    let st_after = engine.pressure_status().expect("status");
    assert!(st_after.counters.low_priority_denied >= 2);
    assert!(st_after.counters.all_telemetry_denied >= 1);

    // Retention is NEVER silently shortened under disk pressure: all previously admitted batches
    // remain fully readable and their stored receipts keep their exact original retention deadlines.
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan under DenyAll");
    let rows = drain(&mut scan).expect("drain scan");
    assert_eq!(
        rows.len(),
        3,
        "no row may be silently evicted under disk pressure"
    );
    for (b, expected_retain) in [(&b0, retain_30d), (&b1, retain_90d), (&b2, retain_90d)] {
        let got = engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, b))
            .expect("receipt lookup continues under DenyAll");
        assert_eq!(got.retain_until_ns, expected_retain);
        assert_eq!(
            got.signal_deadlines[Signal::Metric.code() as usize],
            expected_retain
        );
        assert_eq!(got.dedup_until_ns, b.dedup_until_ns);
    }

    // Control deletion fence (`Engine::deny`) uses reserved capacity: it succeeds under 95% DenyAll
    // while telemetry appends are refused, and fails closed once the reserve is exhausted!
    let reserved_before = engine.pressure_status().unwrap().counters.reserved_admitted;
    let fence_pred = [DeletePredicate::Project {
        project: project_id(99),
    }];
    match engine.deny(&ctx(), &admin(&t, 2), &fence_pred) {
        Outcome::Applied(done) => assert_eq!(done.fences.len(), 1),
        other => panic!("control deny fence must succeed under 95% reserve, got {other:?}"),
    }
    assert!(
        engine.pressure_status().unwrap().counters.reserved_admitted > reserved_before,
        "Engine::deny should account against reserved traffic"
    );

    // Exhaust reserve completely (0 available bytes): control deny write now refuses cleanly with
    // ReserveExhausted, while read-only receipt lookups still continue!
    meter.set_space(1_000_000, 0);
    let fence_pred2 = [DeletePredicate::Project {
        project: project_id(100),
    }];
    match engine.deny(&ctx(), &admin(&t, 3), &fence_pred2) {
        Outcome::NotCommitted(f) => assert_eq!(f.fault().code(), Code::Unavailable),
        other => panic!("control deny must refuse when reserve is exhausted, got {other:?}"),
    }
    assert!(matches!(
        engine.last_pressure_refusal(),
        Some(PressureRefusal::ReserveExhausted {
            available_bytes: 0,
            required_bytes,
        }) if required_bytes > 0
    ));
    let st_exhaust = engine.pressure_status().unwrap();
    assert!(st_exhaust.reserve_exhausted);
    assert_eq!(st_exhaust.counters.reserved_denied, 1);
    let got_after_exhaust = engine
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b0))
        .expect("read-only receipt lookup continues even when write reserve is exhausted");
    assert_eq!(got_after_exhaust.retain_until_ns, retain_30d);

    engine.close().ok();
}

// obligation: D7.1-13 kind=production
#[test]
fn a_full_disk_fsync_failure_still_returns_no_ack_and_latches() {
    // Part 1: Full-disk capacity exhaustion (`ENOSPC` -> `DiskError::DiskLost`) returns no ACK and
    // latches the write domain, marking the node unready while other domains keep serving.
    let rig = Rig::new(2193);
    let t = Tenant::new();
    let (s1, s2) = (slot(10), slot(11));
    let engine = rig.open(&[10, 11], limits(), 1);
    assert_eq!(engine.readiness(), Readiness::Ready);

    let _ = put(&engine, &t, s1, 1, 0, 10, 1);
    let _ = put(&engine, &t, s2, 2, 0, 20, 2);

    // Arm a tight finite capacity on the simulated disk so the next write to s2 hits ENOSPC, AND
    // also verify explicit WAL fsync failure latches immediately with no ACK.
    let cur_used = rig.disk.with(|d| d.used_bytes());
    rig.disk.with(|d| d.set_capacity(Some(cur_used + 32)));
    let big_batch = signal_batch(&t, s2, 3, Signal::Log, RETAIN);
    match engine.append(&ctx(), &t.scope(), &big_batch) {
        Outcome::Applied(_) => panic!("full disk must never return an ACK"),
        Outcome::Ambiguous(f) => assert!(f.latched(), "full-disk write must latch: {f:?}"),
        Outcome::NotCommitted(f) => assert!(f.latched(), "full-disk write must latch: {f:?}"),
        other => panic!("unexpected outcome on full disk: {other:?}"),
    }
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s2)],
            reason: UnreadyReason::Latched,
        }
    );

    // Lift disk capacity and verify s2 stays latched while s1 keeps serving.
    rig.disk.with(|d| d.set_capacity(None));
    match engine.append(&ctx(), &t.scope(), &one(&t, s2, 4, 0, 40, 4)) {
        Outcome::NotCommitted(f) => assert!(f.latched(), "{f:?}"),
        other => panic!("latched domain must continue refusing writes: {other:?}"),
    }
    let _ = put(&engine, &t, s1, 5, 0, 50, 5);

    // Part 2: Explicit WAL fsync failure on s1 also returns no ACK and latches s1 immediately.
    rig.disk
        .with(|d| d.fail_next_sync_data(Path::new("data/g10/wal/seg-00000000000000000000")))
        .expect("arm sync failure");
    match engine.append(&ctx(), &t.scope(), &one(&t, s1, 6, 0, 60, 6)) {
        Outcome::Ambiguous(f) => assert!(f.latched(), "{f:?}"),
        other => panic!("fsync failure must return ambiguous latched, got {other:?}"),
    }
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s1), DomainName::slot(s2)],
            reason: UnreadyReason::Latched,
        }
    );

    engine.close().ok();
}
