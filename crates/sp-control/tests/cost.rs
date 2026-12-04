//! Write-set and bytes-per-commit cost tests for admission, settlement, plan, and evaluation
//! commands (`plan2` Task 2.18).
//!
//! Covers obligations `O46-1`, `O85-1`, and `I-ctl-3`.

use std::path::Path;

use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition};
use sp_control::reserve::{QuotaTarget, canonical_series_id};
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_control::store::{
    ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity, ControlOwnerLoop,
};
use sp_control::table::{EvaluationLedger, LedgerTable, PlanLedger, SettlementLedger, TableKind};
use sp_model::{Id, Outcome};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};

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

// obligation: O46-1
#[test]
fn settlement_and_window_table_cost_grows_per_window_not_per_command() {
    let ctl = id(0xC0, 40);
    let org = id(0x01, 40);
    let scope = org;
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Apply 200 settlement accumulation commands into just 3 settlement windows (windows 1, 2, 3).
    // Table cardinality MUST grow strictly per active window (3), NOT per command (200), and each
    // commit touches ONLY 1 settlement key + 1 retry key!
    for i in 1..=200u64 {
        let window_id = (i % 3) + 1;
        let (out, delta) = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x46, i),
                issued_at_ns: 1_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::SettleWindow {
                    window_id,
                    scope,
                    add_admitted_bytes: 256,
                    add_settled_bytes: 256,
                    add_record_count: 1,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
        assert_eq!(state.settlements().touched_keys(), 1);
        let settle_muts = delta
            .mutations
            .iter()
            .filter(|m| m.table == TableKind::Settlement)
            .count();
        assert_eq!(
            settle_muts, 1,
            "each settlement commit touches only 1 window key"
        );
    }

    assert_eq!(
        state.settlements().record_count(),
        3,
        "settlement table must grow per window (3), not per command (200)"
    );
    let total_records: u64 = state
        .settlements()
        .iter()
        .map(|(_, r)| r.record_count)
        .sum();
    assert_eq!(total_records, 200);
    const {
        assert!(SettlementLedger::MAX_VALUE_BYTES <= 256);
        assert!(PlanLedger::MAX_VALUE_BYTES <= 64);
        assert!(EvaluationLedger::MAX_VALUE_BYTES <= 32);
    }
}

// obligation: O85-1
#[test]
fn reservation_tables_touch_only_their_own_per_request_keys_and_background_writers_batch_per_pass()
{
    let ctl = id(0xC0, 41);
    let org = id(0x01, 41);
    let project = id(0x02, 41);
    let source = id(0x03, 41);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Seed 500 prior reservations with unique series so the reservation and series ledgers are populated.
    for i in 1..=500u64 {
        let sid = canonical_series_id(org, project, format!("bg_m:{i}").as_bytes());
        let (out, _) = apply_cmd(
            &mut state,
            &mut seq,
            Command {
                id: id(0x50, i),
                issued_at_ns: 1_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: id(0xA1, i),
                    org,
                    project,
                    source,
                    batch_id: id(0xB1, i),
                    batch_hash: [1; 32],
                    slot: (i % 4) as u16,
                    policy_epoch: 1,
                    admitted_bytes: 100,
                    new_canonical_series_ids: vec![sid],
                    new_fields_count: 0,
                },
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }
    assert_eq!(state.reservations().record_count(), 500);
    assert_eq!(state.series().record_count(), 500);

    // One new ReserveAdmission touches ONLY:
    // - 1 Reservation key
    // - 3 Quota keys (org, project, source)
    // - 1 Series key (for 1 new series)
    // - 1 Retry key
    // Total = 6 keys (never O(500) prior reservations!).
    let s_new = canonical_series_id(org, project, b"req_m:only-one");
    let (out, delta) = apply_cmd(
        &mut state,
        &mut seq,
        Command {
            id: id(0x50, 999),
            issued_at_ns: 9_999,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: id(0xA1, 999),
                org,
                project,
                source,
                batch_id: id(0xB1, 999),
                batch_hash: [9; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 256,
                new_canonical_series_ids: vec![s_new],
                new_fields_count: 0,
            },
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(state.reservations().touched_keys(), 1);
    assert_eq!(state.quotas().touched_keys(), 3);
    assert_eq!(state.series().touched_keys(), 1);
    assert!(
        delta.touched_keys() <= 8,
        "per-request reservation delta touched {} keys (expected <= 8)",
        delta.touched_keys()
    );
    let _ = QuotaTarget::Org { org };

    // Background writers (settlement, plan, evaluation) batch per pass into ONE WAL + ONE redb 2PC
    // commit via ControlOwnerLoop + ControlDomain::commit_batch (`O85-1`).
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 41), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(4101), Path::new("ctl"), cfg).expect("create");
    let mut owner_loop = ControlOwnerLoop::new(ctl);
    for i in 1..=16u64 {
        owner_loop.submit_command(Command {
            id: id(0x60, i),
            issued_at_ns: 2_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutEvaluationRecord {
                org,
                rule_id: id(0x61, i),
                eval_at_ns: 2_000 + i as i64,
                state_tag: 1,
                value_bits: i,
            },
        });
    }
    let batch = owner_loop.drain_group_commit_batch(32);
    assert_eq!(batch.len(), 16);
    assert_eq!(owner_loop.dispatched_batches(), 1);
    let before = dom.bytes_submitted();
    let outcomes = dom.commit_batch(batch, 3_000, 1).expect("commit_batch");
    let batch_bytes = dom.bytes_submitted() - before;
    assert_eq!(outcomes.len(), 16);
    assert!(outcomes.iter().all(|o| matches!(o, Outcome::Applied(_))));
    // Compare against committing 16 single commands individually: batching per pass amortizes
    // redb 2PC commit-slot + WAL frontier overhead substantially!
    let before_single = dom.bytes_submitted();
    for i in 17..=32u64 {
        let (o, _) = dom
            .commit_command(
                Command {
                    id: id(0x60, i),
                    issued_at_ns: 4_000 + i as i64,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::PutEvaluationRecord {
                        org,
                        rule_id: id(0x61, i),
                        eval_at_ns: 4_000 + i as i64,
                        state_tag: 1,
                        value_bits: i,
                    },
                },
                4_000 + i as i64,
                1,
            )
            .expect("single");
        assert!(matches!(o, Outcome::Applied(_)));
    }
    let single_bytes = dom.bytes_submitted() - before_single;
    assert!(
        batch_bytes < single_bytes / 2,
        "batched pass ({batch_bytes} B) must be dramatically cheaper than 16 unbatched commits ({single_bytes} B)"
    );
}

#[derive(Clone, Copy, Debug)]
enum CostClass {
    Admission,
    Settlement,
    Plan,
    Evaluation,
}

fn measure_class_cost(class: CostClass, prior: usize, samples: usize) -> (f64, u64) {
    let ctl = id(0xC0, 45);
    let org = id(0x01, 45);
    let project = id(0x02, 45);
    let source = id(0x03, 45);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 45), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 128,
            max_tail_bytes: 1024 * 1024,
        },
        segment_bytes: 16 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(sim_disk(4501), Path::new("ctl"), cfg).expect("create");
    match class {
        CostClass::Admission => dom
            .seed_reservation_fixture(org, project, source, prior)
            .expect("seed admission"),
        CostClass::Settlement => dom
            .seed_settlement_fixture(org, prior)
            .expect("seed settlement"),
        CostClass::Plan => dom.seed_plan_fixture(org, prior).expect("seed plan"),
        CostClass::Evaluation => dom
            .seed_evaluation_fixture(org, prior)
            .expect("seed evaluation"),
    }

    // Pin a redb reader across the entire measurement window (worst-case COW page allocation).
    let pinned = dom.pin_reader().expect("pin reader");
    let mut rng = Seed(4509).rng();
    let before = dom.bytes_submitted();
    let mut cuts = 0u64;
    for i in 1..=samples as u64 {
        let cmd_id = Id::random(&mut rng);
        let body = match class {
            CostClass::Admission => Body::ReserveAdmission {
                reservation_id: Id::random(&mut rng),
                org,
                project,
                source,
                batch_id: Id::random(&mut rng),
                batch_hash: [0x42; 32],
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: 64,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
            CostClass::Settlement => Body::SettleWindow {
                window_id: 1_000_000 + i,
                scope: org,
                add_admitted_bytes: 512,
                add_settled_bytes: 512,
                add_record_count: 4,
            },
            CostClass::Plan => Body::PutPlanRecord {
                org,
                plan_id: Id::random(&mut rng),
                payload_hash: [0x55; 32],
                cost_units: 100,
            },
            CostClass::Evaluation => Body::PutEvaluationRecord {
                org,
                rule_id: Id::random(&mut rng),
                eval_at_ns: 90_000 + i as i64,
                state_tag: 1,
                value_bits: i,
            },
        };
        let cmd = Command {
            id: cmd_id,
            issued_at_ns: 90_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body,
        };
        let (out, cut) = dom
            .commit_command(cmd, 90_000 + i as i64, 1)
            .expect("commit");
        assert!(matches!(out, Outcome::Applied(_)));
        if cut.is_some() {
            cuts += 1;
        }
    }
    let total = dom.bytes_submitted() - before;
    drop(pinned);
    (total as f64 / samples as f64, cuts)
}

// obligation: I-ctl-3
#[test]
fn bytes_per_commit_bound_holds_for_admission_settlement_plan_and_evaluation_commits() {
    for class in [
        CostClass::Admission,
        CostClass::Settlement,
        CostClass::Plan,
        CostClass::Evaluation,
    ] {
        let (small_avg, small_cuts) = measure_class_cost(class, 1_000, 160);
        let (large_avg, large_cuts) = measure_class_cost(class, 100_000, 160);
        let ratio = large_avg / small_avg;
        println!(
            "I-ctl-3 {class:?}: 1,000 prior -> {small_avg:.0} B/commit ({small_cuts} cuts); \
             100,000 prior -> {large_avg:.0} B/commit ({large_cuts} cuts); ratio {ratio:.3}"
        );
        assert!(
            small_cuts >= 1 && large_cuts >= 1,
            "{class:?} must amortize at least 1 cut"
        );
        assert!(
            (1.0 / 1.25..=1.25).contains(&ratio),
            "{class:?} bytes/commit scaled with total state: 1,000 -> {small_avg:.0} B vs 100,000 -> {large_avg:.0} B (ratio {ratio:.3})"
        );
    }
}
