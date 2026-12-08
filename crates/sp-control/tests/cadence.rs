//! PR-4 control cut cadence, bounded open-to-ready tail replay (<= 1 s), and independent control
//! WAL, apply lane, owner loop, and reserved-capacity pools (`plan2` Task 2.17).
//!
//! Covers obligations `O32-1` and `D7.1-22`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition};
use sp_control::retry::RetryConfig;
use sp_control::store::{
    ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity, ControlOwnerLoop,
    ControlPoolConfig, ControlPools, DEFAULT_CUT_BYTES, DEFAULT_CUT_COMMANDS,
};
use sp_control::table::LedgerTable;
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

// obligation: O32-1
#[test]
fn a_reopen_replays_only_the_tail_since_the_last_control_cut_and_is_ready_within_the_bound() {
    let cluster_id = id(0xAA, 40);
    let ctl_group = id(0xC0, 40);
    let org = id(0x01, 40);

    // 1. Command-count trigger: cut every 64 commands, then leave 17 unapplied tail entries and reopen.
    let cfg_count = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 64,
            max_tail_bytes: 16 * 1024 * 1024,
        },
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(401), Path::new("ctl"), cfg_count.clone()).expect("create");

    let mut cuts = 0u64;
    for i in 1..=130u64 {
        let cmd = Command {
            id: id(0xA0, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: vec![0x11; 48],
            },
        };
        let (out, cut) = dom
            .commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
        assert!(matches!(out, Outcome::Applied(_)));
        if cut.is_some() {
            cuts += 1;
        }
    }
    assert_eq!(
        cuts, 2,
        "130 commands with cut_commands=64 must trigger 2 cuts (at 64 and 128)"
    );
    assert_eq!(dom.last_cut_index(), 128);

    // Append 17 entries to WAL only (unapplied crash tail since the last cut).
    for j in 1..=17u64 {
        let idx = 130 + j;
        let entry = ControlEntry {
            admission_seq: idx,
            admitted_at_ns: 5_000 + idx as i64,
            term: 1,
            index: idx,
            command: Command {
                id: id(0xA0, idx),
                issued_at_ns: 5_000 + idx as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: id(0x02, idx),
                    value: vec![0x22; 48],
                },
            },
        };
        dom.append_wal_only_for_crash_tail(entry).expect("wal tail");
    }
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, report) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg_count).expect("reopen");
    assert_eq!(report.cut_index, 128);
    assert_eq!(
        report.replayed_tail_entries, 17,
        "reopen must replay ONLY the tail since the last cut"
    );
    assert_eq!(reopened.state().applied_index(), 147);

    // 2. Byte-size trigger: small byte threshold triggers a cut before command count is reached.
    let cfg_bytes = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 2, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 10_000,
            max_tail_bytes: 8 * 1024,
        },
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom_b =
        ControlDomain::create(sim_disk(402), Path::new("ctl"), cfg_bytes).expect("create bytes");
    let mut byte_cuts = 0u64;
    for i in 1..=25u64 {
        let cmd = Command {
            id: id(0xA1, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: vec![0x33; 512],
            },
        };
        let (_, cut) = dom_b
            .commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
        if cut.is_some() {
            byte_cuts += 1;
        }
    }
    assert!(
        byte_cuts >= 1,
        "byte-size threshold must trigger a control cut"
    );

    // 3. Gate-sized control state with worst-case retained tail (DEFAULT_CUT_COMMANDS) reopens in <= 1 s (PR-4).
    let cfg_gate = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 3, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: DEFAULT_CUT_COMMANDS,
            max_tail_bytes: DEFAULT_CUT_BYTES,
        },
        segment_bytes: 16 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom_g = ControlDomain::create(sim_disk(403), Path::new("ctl"), cfg_gate.clone())
        .expect("create gate");
    // Seed 5,000 live control records + cut + worst retained tail of DEFAULT_CUT_COMMANDS unapplied WAL entries.
    dom_g
        .seed_book_fixture(org, 5_000)
        .expect("seed gate state");
    let base_idx = dom_g.state().applied_index();
    let base_seq = dom_g.state().last_admission_seq();
    let tail_len = DEFAULT_CUT_COMMANDS;
    for k in 1..=tail_len {
        let entry = ControlEntry {
            admission_seq: base_seq + k,
            admitted_at_ns: 100_000 + k as i64,
            term: 1,
            index: base_idx + k,
            command: Command {
                id: id(0xA2, k),
                issued_at_ns: 100_000 + k as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: id(0x08, k),
                    value: vec![0x55; 64],
                },
            },
        };
        dom_g
            .append_wal_only_for_crash_tail(entry)
            .expect("append worst tail");
    }
    let gate_disk = dom_g.into_disk().expect("into_disk");
    let start = Instant::now();
    let (gate_reopened, gate_report) =
        ControlDomain::open_existing(gate_disk, Path::new("ctl"), cfg_gate).expect("reopen gate");
    let elapsed = start.elapsed();
    println!(
        "PR-4 control open-to-ready (5,000 prior records + {tail_len} worst-case retained tail entries): {:.1} ms",
        elapsed.as_secs_f64() * 1000.0
    );
    assert_eq!(gate_report.replayed_tail_entries, tail_len);
    assert_eq!(gate_reopened.state().applied_index(), base_idx + tail_len);
    assert!(
        elapsed <= Duration::from_secs(1),
        "PR-4 open-to-ready exceeded 1 s bound: {elapsed:?}"
    );
}

// obligation: D7.1-22
#[test]
fn control_owns_dedicated_wal_apply_lane_owner_loop_and_pools_with_reserved_capacity() {
    let cluster_id = id(0xAA, 41);
    let ctl_group = id(0xC0, 41);
    let org = id(0x01, 41);

    // 1. Dedicated ControlPools have reserved capacity for WAL, ordered apply lane, and reads,
    // completely independent of any data-group pools.
    let pool_cfg = ControlPoolConfig::default();
    let pools = ControlPools::new(pool_cfg);
    let cap = pools.reserved_capacity();
    assert!(cap.wal_threads >= 1 && cap.wal_max_jobs >= 32);
    assert!(cap.apply_threads >= 1 && cap.apply_max_jobs >= 32);
    assert!(cap.read_threads >= 1 && cap.read_max_jobs >= 32);

    // Submit concurrent jobs to all 3 dedicated control pools and verify completion.
    let wal_done = Arc::new(AtomicUsize::new(0));
    let apply_done = Arc::new(AtomicUsize::new(0));
    let read_done = Arc::new(AtomicUsize::new(0));
    for _ in 0..8 {
        let w = wal_done.clone();
        pools
            .submit_wal(
                64,
                Box::new(move || {
                    w.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .expect("wal submit");
        let a = apply_done.clone();
        pools
            .submit_apply(
                64,
                Box::new(move || {
                    a.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .expect("apply submit");
        let r = read_done.clone();
        pools
            .submit_read(
                64,
                Box::new(move || {
                    r.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .expect("read submit");
    }
    pools.close();
    assert_eq!(wal_done.load(Ordering::SeqCst), 8);
    assert_eq!(apply_done.load(Ordering::SeqCst), 8);
    assert_eq!(read_done.load(Ordering::SeqCst), 8);

    // 2. ControlDomain owns its own Domain, WAL (with group commit), redb store, and ControlOwnerLoop.
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(411), Path::new("ctl"), cfg).expect("create control domain");

    // Batch/group commit through ControlOwnerLoop.
    let mut owner = ControlOwnerLoop::new(ctl_group);
    let batch: Vec<Command> = (1..=4u64)
        .map(|i| Command {
            id: id(0xA5, i),
            issued_at_ns: 2_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: format!("g-{i}").into_bytes(),
            },
        })
        .collect();
    for cmd in batch {
        owner.submit_command(cmd);
    }
    let drained = owner.drain_group_commit_batch(16);
    assert_eq!(drained.len(), 4);
    let outcomes = dom.commit_batch(drained, 2_010, 1).expect("group commit");
    assert_eq!(outcomes.len(), 4);
    assert!(outcomes.iter().all(|o| matches!(o, Outcome::Applied(_))));
    assert_eq!(dom.state().books().record_count(), 4);
}

#[test]
fn clean_reopen_preserves_wal_tail_bytes_for_byte_threshold_cut() {
    let cluster_id = id(0xAA, 42);
    let ctl_group = id(0xC0, 42);
    let org = id(0x01, 42);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 10_000,
            max_tail_bytes: 16 * 1024,
        },
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(421), Path::new("ctl"), cfg.clone()).expect("create");
    for i in 1..=10u64 {
        let cmd = Command {
            id: id(0xA6, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: vec![0x77; 512],
            },
        };
        let (_, cut) = dom
            .commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
        assert!(cut.is_none());
    }
    let (cmds_before, bytes_before) = dom.tail_stats();
    assert_eq!(cmds_before, 10);
    assert!(bytes_before > 5_000);

    let disk = dom.into_disk().expect("into_disk");
    let (reopened, report) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert_eq!(report.replayed_tail_entries, 0);
    let (cmds_after, bytes_after) = reopened.tail_stats();
    assert_eq!(cmds_after, cmds_before);
    assert_eq!(
        bytes_after, bytes_before,
        "clean reopen must preserve active WAL tail_bytes for PR-4 byte-size cut cadence"
    );
}
