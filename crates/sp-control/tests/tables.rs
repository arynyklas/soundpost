//! Named per-record ledger tables behind the narrow `LedgerTable` cost/bounds trait and actual
//! write-submission cost bound (`plan2` Task 2.17).
//!
//! Covers obligations `O84-1` and `I-ctl-1`.

use std::path::Path;

use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_control::table::{AdmissionLedger, BookLedger, LedgerTable, SettlementLedger};
use sp_model::{Id, Outcome};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    )
}

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

// obligation: O84-1
#[test]
fn a_commit_writes_only_the_keys_it_touches() {
    let ctl_group = id(0xC0, 10);
    let org = id(0x01, 10);
    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    // Populate 500 books, 100 admissions, and 50 settlement windows.
    let mut seq = 0u64;
    for i in 1..=500u64 {
        seq += 1;
        let cmd = Command {
            id: id(0x70, seq),
            issued_at_ns: seq as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: format!("book-{i}").into_bytes(),
            },
        };
        let (out, _, _) = apply_entry(
            &mut state,
            &ControlEntry {
                admission_seq: seq,
                admitted_at_ns: seq as i64,
                term: 1,
                index: seq,
                command: cmd,
            },
        );
        assert!(matches!(out, Outcome::Applied(_)));
    }

    for i in 1..=100u64 {
        seq += 1;
        let cmd = Command {
            id: id(0x70, seq),
            issued_at_ns: seq as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutAdmissionRecord {
                reservation_id: id(0x03, i),
                org,
                project: id(0x04, 1),
                slot: (i % 64) as u16,
                policy_epoch: 1,
                bytes: 4096,
                series: 4,
                state: 1,
            },
        };
        assert!(matches!(
            apply_entry(
                &mut state,
                &ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: seq as i64,
                    term: 1,
                    index: seq,
                    command: cmd
                }
            )
            .0,
            Outcome::Applied(_)
        ));
    }

    for i in 1..=50u64 {
        seq += 1;
        let cmd = Command {
            id: id(0x70, seq),
            issued_at_ns: seq as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutSettlementWindow {
                window_id: i,
                scope: org,
                admitted_bytes: 1024,
                settled_bytes: 1024,
                record_count: 8,
            },
        };
        assert!(matches!(
            apply_entry(
                &mut state,
                &ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: seq as i64,
                    term: 1,
                    index: seq,
                    command: cmd
                }
            )
            .0,
            Outcome::Applied(_)
        ));
    }

    // Verify all named per-record tables expose the narrow LedgerTable contract.
    assert_eq!(state.books().record_count(), 500);
    assert_eq!(state.admissions().record_count(), 100);
    assert_eq!(state.settlements().record_count(), 50);
    const {
        assert!(BookLedger::MAX_VALUE_BYTES <= 2048);
        assert!(AdmissionLedger::MAX_VALUE_BYTES <= 256);
        assert!(SettlementLedger::MAX_VALUE_BYTES <= 256);
    }

    // Mutate ONE book key: delta must touch ONLY that book key + 1 retry key (2 keys total, NOT 500!).
    seq += 1;
    let one_book = id(0x02, 42);
    let before_book_bytes = state.books().bytes_written();
    let cmd = Command {
        id: id(0x70, seq),
        issued_at_ns: seq as i64,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::Version(
            RecordKey::Book {
                org,
                book_id: one_book,
            },
            1,
        ),
        body: Body::PutBookRecord {
            org,
            book_id: one_book,
            value: b"single-key-update".to_vec(),
        },
    };
    let (out, delta, _) = apply_entry(
        &mut state,
        &ControlEntry {
            admission_seq: seq,
            admitted_at_ns: seq as i64,
            term: 1,
            index: seq,
            command: cmd,
        },
    );
    assert!(matches!(out, Outcome::Applied(_)));
    assert_eq!(state.books().touched_keys(), 1, "only 1 book key touched");
    assert_eq!(delta.touched_keys(), 2, "1 book key + 1 retry key only");
    assert!(state.books().bytes_written() - before_book_bytes < 256);

    // Mutate ONE admission key: touches only its own reservation key + 1 retry key.
    seq += 1;
    let cmd_adm = Command {
        id: id(0x70, seq),
        issued_at_ns: seq as i64,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PutAdmissionRecord {
            reservation_id: id(0x03, 999),
            org,
            project: id(0x04, 1),
            slot: 7,
            policy_epoch: 1,
            bytes: 512,
            series: 1,
            state: 1,
        },
    };
    let (_, delta_adm, _) = apply_entry(
        &mut state,
        &ControlEntry {
            admission_seq: seq,
            admitted_at_ns: seq as i64,
            term: 1,
            index: seq,
            command: cmd_adm,
        },
    );
    assert_eq!(state.admissions().touched_keys(), 1);
    assert_eq!(delta_adm.touched_keys(), 2);
}

struct MeasuredCost {
    avg_bytes: f64,
    total_bytes: u64,
    cuts_run: u64,
    samples: usize,
}

/// Loads `prior` book fixture records into a real `ControlDomain` (WAL + frontier + redb 2PC + cuts),
/// pins a `redb` reader on that state, then measures actual `Disk::bytes_submitted()` across `samples`
/// commits (including at least one full control cut for cut amortization).
fn measure_control_commit_cost(prior: usize, samples: usize) -> MeasuredCost {
    let ctl_group = id(0xC0, 11);
    let org = id(0x01, 11);
    let disk = sim_disk(88);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 11), 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 128,
            max_tail_bytes: 1024 * 1024,
        },
        segment_bytes: 16 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(disk, Path::new("ctl"), cfg).expect("create");

    // Bulk-seed `prior` book records in batches of 500 directly through the store seed helper
    // so both 1,000 and 100,000 states are real redb B-trees with the exact same record format.
    dom.seed_book_fixture(org, prior).expect("seed fixture");

    // Pin a redb reader for the entire measurement window (worst-case copy-on-write page allocation).
    let pinned = dom.pin_reader().expect("pin reader");
    let mut rng = Seed(9001).rng();
    let before = dom.bytes_submitted();
    let mut cuts_run = 0u64;
    for i in 1..=samples as u64 {
        let cmd = Command {
            id: Id::random(&mut rng),
            issued_at_ns: 10_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: Id::random(&mut rng),
                value: vec![0x42u8; 64],
            },
        };
        let (out, cut_report) = dom
            .commit_command(cmd, 10_000 + i as i64, 1)
            .expect("commit");
        assert!(matches!(out, Outcome::Applied(_)));
        if cut_report.is_some() {
            cuts_run += 1;
        }
    }
    let total_bytes = dom.bytes_submitted() - before;
    drop(pinned);
    MeasuredCost {
        avg_bytes: total_bytes as f64 / samples as f64,
        total_bytes,
        cuts_run,
        samples,
    }
}

// obligation: I-ctl-1, O84-1
#[test]
fn bytes_per_control_commit_do_not_depend_on_total_state() {
    // 160 samples with cut_commands = 128 guarantees at least 1 full control cut is amortized in BOTH runs!
    let small = measure_control_commit_cost(1_000, 160);
    let large = measure_control_commit_cost(100_000, 160);
    let ratio = large.avg_bytes / small.avg_bytes;
    println!(
        "control commit actual write submission (WAL + frontier + redb 2PC + cut amortization, pinned reader): \
         1,000 prior -> avg {:.0} B/commit ({} total, {} cuts over {} samples); \
         100,000 prior -> avg {:.0} B/commit ({} total, {} cuts over {} samples); ratio {:.3}",
        small.avg_bytes,
        small.total_bytes,
        small.cuts_run,
        small.samples,
        large.avg_bytes,
        large.total_bytes,
        large.cuts_run,
        large.samples,
        ratio
    );
    assert!(
        small.cuts_run >= 1 && large.cuts_run >= 1,
        "cut amortization must be exercised"
    );
    assert!(
        (1.0 / 1.25..=1.25).contains(&ratio),
        "bytes per control commit grew with total state: 1,000 -> {:.0} B vs 100,000 -> {:.0} B (ratio {:.3} > 1.25)",
        small.avg_bytes,
        large.avg_bytes,
        ratio
    );
}
