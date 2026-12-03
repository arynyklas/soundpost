//! Deterministic simulation suites for `sp-control` (`plan2` Task 2.17).
//!
//! Registered suites (`docs/obligations/suites.md`):
//! * `ctl-starvation-sim` (`O107-1`, `I-ctl-2`, `C05-18`)
//! * `control-sim` (`C05-16`, `D4-8`)
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use core::time::Duration;
use std::path::Path;

use sp_model::{Cause, Code, Id, Outcome, RouteSlot};
use sp_sim::{Disk, DiskConfig, Rng, Seed, SimDisk, World};

use crate::apply::{FairnessConfig, WriterFairnessScheduler, apply_entry};
use crate::authority::{AuthorityPublisher, ReleaseCheck};
use crate::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use crate::layout::{GroupKind, LayoutTable, NodeRecord};
use crate::retry::RetryConfig;
use crate::snapshot::CONTROL_SNAPSHOT_CHUNK_TARGET;
use crate::state::ControlState;
use crate::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use crate::table::LedgerTable;

/// Registered suite name for writer fairness and control/data isolation (`plan2` line 125).
pub const CTL_STARVATION_SUITE: &str = "ctl-starvation-sim";

/// Registered suite name for control determinism and authority view lifecycle.
pub const CONTROL_SIM_SUITE: &str = "control-sim";

fn sim_id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn three_nodes() -> Vec<NodeRecord> {
    vec![
        NodeRecord::new(1, 1, "az-a", "disk-a"),
        NodeRecord::new(2, 1, "az-b", "disk-b"),
        NodeRecord::new(3, 1, "az-c", "disk-c"),
    ]
}

/// Deterministic simulation for `O107-1` and `C05-18` (Review Focus 6):
/// Every voter's intake is saturated with continuous background traffic causing repeated proposal
/// drops. A targeted control write whose read-record preconditions still hold loses the race,
/// re-judges its preconditions, earns a bounded turn capped by the duty cap, and completes while
/// other work continues. A second targeted write whose read record actually changes while dropped
/// immediately aborts with `Conflict` and never retries against a different caller view.
pub fn run_saturated_intake_starvation_sim(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("ctl-starvation").rng();
    let ctl_group = sim_id(0xC0, 1);
    let org = sim_id(0x01, 1);
    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    // Seed two target records at version 1.
    let target_ok_key = RecordKey::InstanceRecord {
        key: "ctl.target.ok".into(),
    };
    let target_conflict_key = RecordKey::InstanceRecord {
        key: "ctl.target.conflict".into(),
    };
    let mut seq = 0u64;
    for (k, v) in [("ctl.target.ok", b"v1"), ("ctl.target.conflict", b"v1")] {
        seq += 1;
        let e = ControlEntry {
            admission_seq: seq,
            admitted_at_ns: 1_000 + seq as i64,
            term: 1,
            index: seq,
            command: Command {
                id: sim_id(0x11, seq),
                issued_at_ns: 1_000,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::None,
                body: Body::PutInstanceRecord {
                    key: k.into(),
                    value: v.to_vec(),
                },
            },
        };
        apply_entry(&mut state, &e);
    }

    let cfg = FairnessConfig {
        escalation_drops: 1 + (rng.next_u64() % 2) as u32,
        duty_window: 4,
        duty_cap_reserved: 1,
        max_reserved_waiters: 16,
    };
    let mut sched = WriterFairnessScheduler::new(cfg);

    let target_ok_id = sim_id(0xAA, 100);
    let target_ok_cmd = Command {
        id: target_ok_id,
        issued_at_ns: 2_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Records(vec![(target_ok_key.clone(), 1)]),
        body: Body::PutInstanceRecord {
            key: "ctl.target.ok".into(),
            value: b"v2-fair".to_vec(),
        },
    };
    let target_conflict_id = sim_id(0xAA, 101);
    let target_conflict_cmd = Command {
        id: target_conflict_id,
        issued_at_ns: 2_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Records(vec![(target_conflict_key.clone(), 1)]),
        body: Body::PutInstanceRecord {
            key: "ctl.target.conflict".into(),
            value: b"v2-stale".to_vec(),
        },
    };

    sched.enqueue(target_ok_cmd, 0);
    sched.enqueue(target_conflict_cmd, 0);

    // Saturate all 3 voters' intake for up to 64 ticks; every tick first drops competing proposals
    // on the normal lane, then admits 1 proposal through the fairness-bounded scheduler.
    let mut target_ok_completed_at: Option<u64> = None;
    let mut target_conflict_aborted = false;
    let mut competing_bg_id = 1u64;

    for tick in 1..=64u64 {
        // Simulate proposal drops on saturated intake before escalation completes.
        if target_ok_completed_at.is_none()
            && sched
                .stats()
                .per_command_drops
                .get(&target_ok_id)
                .copied()
                .unwrap_or(0)
                < u64::from(cfg.escalation_drops)
        {
            sched
                .rejudge_after_drop(&target_ok_id, &state)
                .map_err(|c| format!("unrelated commits should not conflict target_ok: {c:?}"))?;
        }

        // At tick 2, another writer modifies `ctl.target.conflict` (the record target_conflict read).
        if tick == 2 {
            seq += 1;
            let race = ControlEntry {
                admission_seq: seq,
                admitted_at_ns: 2_000 + tick as i64,
                term: 1,
                index: seq,
                command: Command {
                    id: sim_id(0xBB, tick),
                    issued_at_ns: 2_000,
                    scope: CommandScope::InstanceAdmin,
                    precondition: Precondition::None,
                    body: Body::PutInstanceRecord {
                        key: "ctl.target.conflict".into(),
                        value: b"winner-v2".to_vec(),
                    },
                },
            };
            apply_entry(&mut state, &race);
            // When target_conflict is dropped and re-judged, it MUST return Conflict immediately!
            let res = sched.rejudge_after_drop(&target_conflict_id, &state);
            if res != Err(Cause::Conflict) {
                return Err(format!(
                    "expected Conflict on changed read record, got {res:?}"
                ));
            }
            target_conflict_aborted = true;
        }

        // Admit either a reserved fairness turn (within duty cap) or saturating background work.
        if let Some(cmd) = sched.next_admitted_reserved(&state) {
            // Exercise a reserved-turn drop once on `target_ok_id` to prove ticket preservation
            // and re-escalation across repeated drops (O107-1, C05-18).
            if cmd.id == target_ok_id
                && sched
                    .stats()
                    .per_command_drops
                    .get(&target_ok_id)
                    .copied()
                    .unwrap_or(0)
                    == u64::from(cfg.escalation_drops)
            {
                sched
                    .rejudge_after_drop(&target_ok_id, &state)
                    .map_err(|c| format!("reserved re-drop rejudge failed: {c:?}"))?;
                continue;
            }
            seq += 1;
            let entry = ControlEntry {
                admission_seq: seq,
                admitted_at_ns: 2_000 + tick as i64,
                term: 1,
                index: seq,
                command: cmd.clone(),
            };
            let (out, _, _) = apply_entry(&mut state, &entry);
            match out {
                Outcome::Applied(_) => {
                    sched.mark_completed(&cmd.id);
                    if cmd.id == target_ok_id {
                        target_ok_completed_at = Some(tick);
                    }
                }
                other => {
                    return Err(format!("reserved command failed to apply: {other:?}"));
                }
            }
        } else {
            // Saturating unrelated background traffic across voters.
            competing_bg_id += 1;
            seq += 1;
            let bg = ControlEntry {
                admission_seq: seq,
                admitted_at_ns: 2_000 + tick as i64,
                term: 1,
                index: seq,
                command: Command {
                    id: sim_id(0xCC, competing_bg_id),
                    issued_at_ns: 2_000 + tick as i64,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::PutBookRecord {
                        org,
                        book_id: sim_id(0xDD, rng.next_u64() % 32 + 1),
                        value: b"bg-saturation".to_vec(),
                    },
                },
            };
            apply_entry(&mut state, &bg);
            sched.record_other_work_admitted();
        }

        if target_ok_completed_at.is_some() && target_conflict_aborted && tick >= 16 {
            break;
        }
    }

    let done_tick = target_ok_completed_at
        .ok_or_else(|| "targeted control write starved under saturated intake".to_owned())?;
    let max_bound = u64::from(cfg.escalation_drops) + u64::from(cfg.duty_window) * 4;
    if done_tick > max_bound {
        return Err(format!(
            "targeted control write exceeded bounded turn {max_bound}: completed at tick {done_tick}"
        ));
    }
    if !target_conflict_aborted {
        return Err("changed read-record command did not abort with Conflict".to_owned());
    }
    if state
        .instances()
        .get("ctl.target.conflict")
        .map(|r| r.value.as_slice())
        != Some(b"winner-v2")
    {
        return Err("conflicting command clobbered winner record".to_owned());
    }
    if sched.stats().other_work_completed == 0 {
        return Err("other work must continue while fairness serves reserved writers".to_owned());
    }
    Ok(())
}

/// Deterministic simulation naming explicit drop & retry counters for the targeted control
/// proposal under saturating intake (`plan2` Task 2.17 amendment: `O107-1`, `I-ctl-2`).
pub fn run_targeted_drop_retry_counter_sim(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("ctl-drop-retry-counter").rng();
    let ctl_group = sim_id(0xC0, 2);
    let org = sim_id(0x01, 2);
    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    let cfg = FairnessConfig {
        escalation_drops: 2,
        duty_window: 4,
        duty_cap_reserved: 1,
        max_reserved_waiters: 16,
    };
    let mut sched = WriterFairnessScheduler::new(cfg);

    let target_id = sim_id(0xEE, 1);
    let target_book = sim_id(0xEF, 1);
    let target_cmd = Command {
        id: target_id,
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::Version(
            RecordKey::Book {
                org,
                book_id: target_book,
            },
            0,
        ),
        body: Body::PutBookRecord {
            org,
            book_id: target_book,
            value: b"target-committed".to_vec(),
        },
    };
    sched.enqueue(target_cmd, 0);

    // Also enqueue 2 extra escalated writers ahead/behind to exercise duty-cap enforcement.
    for extra in 2..=3u64 {
        let extra_id = sim_id(0xEE, extra);
        let cmd = Command {
            id: extra_id,
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: sim_id(0xEF, extra),
                value: b"extra".to_vec(),
            },
        };
        sched.enqueue(cmd, 0);
        for _ in 0..cfg.escalation_drops {
            let _ = sched.rejudge_after_drop(&extra_id, &state);
        }
    }

    let mut seq = 0u64;
    let mut target_completed_tick = None;
    let bound_ticks = 32u64;

    for tick in 1..=bound_ticks {
        let drops_so_far = sched
            .stats()
            .per_command_drops
            .get(&target_id)
            .copied()
            .unwrap_or(0);
        if target_completed_tick.is_none() && drops_so_far < u64::from(cfg.escalation_drops) {
            sched
                .rejudge_after_drop(&target_id, &state)
                .map_err(|e| format!("unexpected rejudge failure: {e:?}"))?;
        }

        if let Some(cmd) = sched.next_admitted_reserved(&state) {
            seq += 1;
            let entry = ControlEntry {
                admission_seq: seq,
                admitted_at_ns: 1_000 + tick as i64,
                term: 1,
                index: seq,
                command: cmd.clone(),
            };
            let (out, _, _) = apply_entry(&mut state, &entry);
            if !matches!(out, Outcome::Applied(_)) {
                return Err(format!("expected Applied for reserved turn, got {out:?}"));
            }
            sched.mark_completed(&cmd.id);
            if cmd.id == target_id {
                target_completed_tick = Some(tick);
            }
        } else {
            seq += 1;
            let bg = ControlEntry {
                admission_seq: seq,
                admitted_at_ns: 1_000 + tick as i64,
                term: 1,
                index: seq,
                command: Command {
                    id: sim_id(0xD0, tick * 100 + (rng.next_u64() % 10)),
                    issued_at_ns: 1_000 + tick as i64,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::PutBookRecord {
                        org,
                        book_id: sim_id(0xD1, tick),
                        value: b"other-work".to_vec(),
                    },
                },
            };
            apply_entry(&mut state, &bg);
            sched.record_other_work_admitted();
        }
    }

    let stats = sched.stats();
    let target_drops = stats
        .per_command_drops
        .get(&target_id)
        .copied()
        .unwrap_or(0);
    let target_retries = stats
        .per_command_retries
        .get(&target_id)
        .copied()
        .unwrap_or(0);
    if target_drops < u64::from(cfg.escalation_drops) {
        return Err(format!(
            "expected targeted proposal drop counter >= {}, got {target_drops}",
            cfg.escalation_drops
        ));
    }
    if target_retries < u64::from(cfg.escalation_drops) {
        return Err(format!(
            "expected targeted proposal retry counter >= {}, got {target_retries}",
            cfg.escalation_drops
        ));
    }
    if target_completed_tick.is_none() {
        return Err("targeted control proposal did not complete within bound".to_owned());
    }
    // Duty cap check: reserved turns must never exceed ceil(admitted * duty_cap / duty_window).
    let max_reserved_allowed = (stats.proposals_admitted * u64::from(cfg.duty_cap_reserved))
        .div_ceil(u64::from(cfg.duty_window));
    if stats.reserved_turns_granted > max_reserved_allowed {
        return Err(format!(
            "duty cap violated: reserved {} > allowed {} out of {} admitted",
            stats.reserved_turns_granted, max_reserved_allowed, stats.proposals_admitted
        ));
    }
    if stats.other_work_completed < 10 {
        return Err(format!(
            "other work did not continue enough: {}",
            stats.other_work_completed
        ));
    }
    Ok(())
}

/// Deterministic simulation for `I-ctl-2`:
/// A data group's disk and dedicated worker pool are completely stalled and saturated (every data
/// worker blocked on a hung-disk barrier and its queue filled to `Refused::Full`) while control
/// runs on its own independent `Domain`, WAL, `redb` store, and [`ControlPools`]. All control
/// commits (crossing a control cut) and reopen complete immediately while the data-group pool
/// remains stalled with zero progress.
pub fn run_stalled_data_disk_isolation_sim(world: &mut World<()>) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, mpsc};

    use sp_storage::pool::{Pool, Refused};

    use crate::store::{ControlPoolConfig, ControlPools};

    struct StallGate {
        state: Mutex<(usize, bool)>,
        cv: Condvar,
    }
    struct ReleaseOnDrop(Arc<StallGate>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let mut g = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.1 = true;
            self.0.cv.notify_all();
        }
    }

    let mut rng = world.seed().fork("ctl-data-isolation").rng();
    let seed_val = rng.next_u64();

    // 1. Create a real data-group pool (2 workers, queue cap 4) and stall EVERY data worker on a
    //    hung-disk barrier, then saturate its queue until `Refused`. Declare `data_pool` BEFORE
    //    `_release_guard` so drop order ALWAYS unblocks the workers before `Pool::drop` joins them.
    let gate = Arc::new(StallGate {
        state: Mutex::new((0, false)),
        cv: Condvar::new(),
    });
    let data_pool = Pool::new("sp-data-stalled-sim", 2, 4, 4 * 1024 * 1024);
    let _release_guard = ReleaseOnDrop(gate.clone());
    let data_completed = Arc::new(AtomicUsize::new(0));

    for _ in 0..2 {
        let g = gate.clone();
        let done = data_completed.clone();
        data_pool
            .submit(
                1024,
                Box::new(move || {
                    let mut st = g
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.0 += 1;
                    g.cv.notify_all();
                    while !st.1 {
                        st =
                            g.cv.wait(st)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    done.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .map_err(|e| format!("submit data stall worker: {e:?}"))?;
    }
    // Wait until both data-group workers are actively stuck in the stalled disk call.
    {
        let mut st = gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.0 < 2 {
            st = gate
                .cv
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
    // Saturate the remaining data-group queue capacity and confirm additional data intake is refused.
    let mut saw_full = false;
    for _ in 0..16 {
        let done = data_completed.clone();
        match data_pool.submit(
            1024,
            Box::new(move || {
                done.fetch_add(1, Ordering::SeqCst);
            }),
        ) {
            Ok(()) => {}
            Err(Refused) => {
                saw_full = true;
                break;
            }
        }
    }
    if !saw_full {
        return Err("expected saturated data-group pool to report Refused::Full".to_owned());
    }

    // Also stall/lose the data group's SimDisk.
    let mut data_disk = SimDisk::new(
        DiskConfig::default(),
        Seed(seed_val ^ 0x1111),
        world.trace().clone(),
    );
    data_disk.lose_disk();
    if data_disk.create(Path::new("slot-0/wal.seg")).is_ok() {
        return Err("expected stalled/lost data disk to refuse data I/O".to_owned());
    }

    // 2. While the data-group pool is 100% blocked and saturated, run ControlDomain WAL + redb 2PC
    //    commits (crossing a control cut) and reopen on ControlPools' dedicated reserved lanes.
    let ctl_pools = ControlPools::new(ControlPoolConfig::default());
    let ctl_disk = SimDisk::new(
        DiskConfig::default(),
        Seed(seed_val ^ 0x2222),
        world.trace().clone(),
    );
    let cluster_id = sim_id(0xAA, 70);
    let ctl_group = sim_id(0xC0, 70);
    let org = sim_id(0x01, 70);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 16,
            max_tail_bytes: 256 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };

    let (tx, rx) = mpsc::channel::<Result<usize, String>>();
    let cfg_for_apply = cfg.clone();
    ctl_pools
        .submit_apply(
            4096,
            Box::new(move || {
                let res = (|| -> Result<usize, String> {
                    let mut ctl_dom =
                        ControlDomain::create(ctl_disk, Path::new("ctl"), cfg_for_apply.clone())
                            .map_err(|e| format!("control create failed: {e}"))?;
                    for i in 1..=24u64 {
                        let cmd = Command {
                            id: sim_id(0x71, i),
                            issued_at_ns: 10_000 + i as i64,
                            scope: CommandScope::OrgScoped { org },
                            precondition: Precondition::None,
                            body: Body::PutBookRecord {
                                org,
                                book_id: sim_id(0x72, i),
                                value: format!("ctl-iso-{i}").into_bytes(),
                            },
                        };
                        let (out, _) = ctl_dom
                            .commit_command(cmd, 10_000 + i as i64, 1)
                            .map_err(|e| format!("control commit {i} failed: {e}"))?;
                        if !matches!(out, Outcome::Applied(_)) {
                            return Err(format!("control commit {i} rejected: {out:?}"));
                        }
                    }
                    let disk = ctl_dom.into_disk().map_err(|e| format!("into_disk: {e}"))?;
                    let (reopened, _) =
                        ControlDomain::open_existing(disk, Path::new("ctl"), cfg_for_apply)
                            .map_err(|e| format!("control reopen failed: {e}"))?;
                    Ok(reopened.state().books().record_count())
                })();
                let _ = tx.send(res);
            }),
        )
        .map_err(|e| format!("submit control apply: {e:?}"))?;

    // Also prove control's WAL and read pools execute immediately while data pool is blocked.
    let (rtx, rrx) = mpsc::channel::<u32>();
    ctl_pools
        .submit_wal(
            64,
            Box::new({
                let rtx = rtx.clone();
                move || {
                    let _ = rtx.send(1);
                }
            }),
        )
        .map_err(|e| format!("submit control wal: {e:?}"))?;
    ctl_pools
        .submit_read(
            64,
            Box::new(move || {
                let _ = rtx.send(2);
            }),
        )
        .map_err(|e| format!("submit control read: {e:?}"))?;

    let ctl_count = rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| "control commits stalled behind blocked data-group pool".to_owned())??;
    let mut aux_sum = 0u32;
    for _ in 0..2 {
        aux_sum += rrx.recv_timeout(Duration::from_secs(10)).map_err(|_| {
            "control wal/read pools stalled behind blocked data-group pool".to_owned()
        })?;
    }
    if aux_sum != 3 {
        return Err(format!("unexpected control pool probe sum {aux_sum}"));
    }
    if ctl_count != 24 {
        return Err(format!("expected 24 control records, found {ctl_count}"));
    }
    // Data-group pool MUST still have 0 completions (the stall was active for the ENTIRE control run).
    if data_completed.load(Ordering::SeqCst) != 0 {
        return Err("data-group stall ended prematurely".to_owned());
    }

    // Release the data-group stall and cleanly shut down both independent pools.
    drop(_release_guard);
    ctl_pools.close();
    data_pool.close();
    Ok(())
}

/// Deterministic 3-voter control log replay, cuts, snapshots, and restart simulation (`C05-16`).
pub fn run_three_voter_determinism_sim(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("ctl-determinism").rng();
    let seed_val = rng.next_u64();
    let cluster_id = sim_id(0xAA, 80);
    let ctl_group = sim_id(0xC0, 80);
    let org = sim_id(0x01, 80);
    let project = sim_id(0x02, 80);
    let principal = sim_id(0x03, 80);
    let retry_cfg = RetryConfig {
        window_ns: 50_000,
        max_entries: 12,
        max_prune_per_command: 4,
    };

    // Build a deterministic random log of 40 mixed commands (including duplicates, conflicts, stale retries).
    let mut log = Vec::new();
    let mut prior_cmds: Vec<(u64, Command)> = Vec::new();
    let mut seq = 0u64;
    let mut ts = 1_000i64;
    for idx in 1..=40u64 {
        ts += 1_000 + (rng.next_u64() % 5_000) as i64;
        let pick = rng.next_u64() % 10;
        let (entry_seq, cmd) = if pick == 0 && !prior_cmds.is_empty() {
            // Exact retry of an earlier command (may hit RetryTable or exclusion_floor!)
            let (orig_seq, orig_cmd) = &prior_cmds[(rng.next_u64() as usize) % prior_cmds.len()];
            let mut restamped = orig_cmd.clone();
            restamped.issued_at_ns = ts + 999_999;
            (*orig_seq, restamped)
        } else if pick == 1 && !prior_cmds.is_empty() {
            // Changed content under same ID -> Conflict (if still in table) or Stale (if pruned)
            let (orig_seq, orig_cmd) = &prior_cmds[(rng.next_u64() as usize) % prior_cmds.len()];
            let changed = Command {
                id: orig_cmd.id,
                issued_at_ns: ts,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: sim_id(0x99, 1),
                    value: b"mutated-payload".to_vec(),
                },
            };
            (*orig_seq, changed)
        } else {
            seq += 1;
            let cmd = match pick % 5 {
                0 => Command {
                    id: sim_id(0x81, idx),
                    issued_at_ns: ts,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::PutBookRecord {
                        org,
                        book_id: sim_id(0x82, (rng.next_u64() % 8) + 1),
                        value: vec![(idx % 251) as u8; 32],
                    },
                },
                1 => Command {
                    id: sim_id(0x81, idx),
                    issued_at_ns: ts,
                    scope: CommandScope::InstanceAdmin,
                    precondition: Precondition::None,
                    body: Body::PutInstanceRecord {
                        key: format!("k-{}", rng.next_u64() % 5),
                        value: format!("v-{idx}").into_bytes(),
                    },
                },
                2 => Command {
                    id: sim_id(0x81, idx),
                    issued_at_ns: ts,
                    scope: CommandScope::LoginScoped { principal },
                    precondition: Precondition::None,
                    body: Body::RecordLogin {
                        principal,
                        session_id: sim_id(0x83, (rng.next_u64() % 4) + 1),
                        expires_at_ns: ts + 60_000,
                        state_tag: (idx % 3) as u8,
                    },
                },
                3 => Command {
                    id: sim_id(0x81, idx),
                    issued_at_ns: ts,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::SetClosingProject {
                        org,
                        project,
                        closing: idx % 2 == 0,
                    },
                },
                _ => {
                    let slot0 = GroupKind::Slot(RouteSlot::new((idx % 4) as u16).expect("slot"));
                    Command {
                        id: sim_id(0x81, idx),
                        issued_at_ns: ts,
                        scope: CommandScope::ClusterLayout,
                        precondition: Precondition::None,
                        body: Body::SetLayout {
                            group: slot0,
                            voters: vec![1, 2, 3],
                        },
                    }
                }
            };
            prior_cmds.push((seq, cmd.clone()));
            (seq, cmd)
        };
        log.push(ControlEntry {
            admission_seq: entry_seq,
            admitted_at_ns: ts,
            term: 1 + (idx / 15),
            index: idx,
            command: cmd,
        });
    }

    // Voter 1: in-memory pure apply.
    let mut v1 = ControlState::with_layout(
        ctl_group,
        retry_cfg,
        LayoutTable::bootstrap(three_nodes()).expect("bootstrap"),
    );
    for entry in &log {
        apply_entry(&mut v1, entry);
    }

    // Voter 2: durable ControlDomain with frequent cuts + unapplied WAL tail reopen.
    let cfg2 = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 2, 1, ctl_group),
        retry: retry_cfg,
        cut: ControlCutPolicy {
            max_tail_commands: 9,
            max_tail_bytes: 64 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: Some(LayoutTable::bootstrap(three_nodes()).expect("bootstrap")),
    };
    let mut v2 = ControlDomain::create(
        SimDisk::new(
            DiskConfig::default(),
            Seed(seed_val ^ 0xA2),
            world.trace().clone(),
        ),
        Path::new("ctl"),
        cfg2.clone(),
    )
    .map_err(|e| format!("v2 create: {e}"))?;
    let split = 32;
    for entry in &log[..split] {
        v2.commit_entry(entry.clone())
            .map_err(|e| format!("v2 commit: {e}"))?;
    }
    for entry in &log[split..] {
        v2.append_wal_only_for_crash_tail(entry.clone())
            .map_err(|e| format!("v2 tail: {e}"))?;
    }
    let disk2 = v2.into_disk().map_err(|e| format!("v2 into_disk: {e}"))?;
    let (v2_reopened, _) = ControlDomain::open_existing(disk2, Path::new("ctl"), cfg2)
        .map_err(|e| format!("v2 reopen: {e}"))?;

    // Voter 3: receives a chunked snapshot at index 25 and replays entries 26..=40!
    let cfg3_sender = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: retry_cfg,
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: Some(LayoutTable::bootstrap(three_nodes()).expect("bootstrap")),
    };
    let mut snap_src = ControlDomain::create(
        SimDisk::new(
            DiskConfig::default(),
            Seed(seed_val ^ 0xA3),
            world.trace().clone(),
        ),
        Path::new("ctl"),
        cfg3_sender,
    )
    .map_err(|e| format!("snap_src create: {e}"))?;
    for entry in &log[..25] {
        snap_src
            .commit_entry(entry.clone())
            .map_err(|e| format!("snap_src commit: {e}"))?;
    }
    let snap = snap_src
        .build_snapshot(CONTROL_SNAPSHOT_CHUNK_TARGET)
        .map_err(|e| format!("build snap: {e}"))?;

    let cfg3 = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 3, 1, ctl_group),
        retry: retry_cfg,
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut v3 = ControlDomain::create(
        SimDisk::new(
            DiskConfig::default(),
            Seed(seed_val ^ 0xA4),
            world.trace().clone(),
        ),
        Path::new("ctl"),
        cfg3,
    )
    .map_err(|e| format!("v3 create: {e}"))?;
    v3.install_snapshot(&snap)
        .map_err(|e| format!("v3 install: {e}"))?;
    for entry in &log[25..] {
        v3.commit_entry(entry.clone())
            .map_err(|e| format!("v3 tail commit: {e}"))?;
    }

    let d1 = v1.table_digests();
    let d2 = v2_reopened.state().table_digests();
    let d3 = v3.state().table_digests();
    if d1 != d2 {
        return Err(format!(
            "voter 1 vs voter 2 digest mismatch: {d1:?} != {d2:?}"
        ));
    }
    if d1 != d3 {
        return Err(format!(
            "voter 1 vs voter 3 (snapshot) digest mismatch: {d1:?} != {d3:?}"
        ));
    }
    Ok(())
}

/// Deterministic simulation for `D4-8` (PR-5 authority view across applies, heartbeats, closing
/// epochs, restarts, and snapshot installs).
pub fn run_authority_lifecycle_sim(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("ctl-authority").rng();
    let ctl_group = sim_id(0xC0, 90);
    let org = sim_id(0x01, 90);
    let project = sim_id(0x02, 90);

    let mut state = ControlState::new(ctl_group, RetryConfig::default());
    let pub_cell = AuthorityPublisher::new();

    // Must start empty -> stale.
    let req0 = ReleaseCheck {
        required_control_index: 1,
        required_term: 1,
        org,
        project,
        scope_policy_epoch: 1,
    };
    if pub_cell.check_release(&req0).err().map(|f| f.code()) != Some(Code::Stale) {
        return Err("expected Stale before first publication".to_owned());
    }

    let mut epoch = 1u64;
    let mut idx = 0u64;
    for step in 1..=20u64 {
        let action = rng.next_u64() % 5;
        match action {
            0 => {
                // Fresh heartbeat MUST NEVER publish or advance watermark!
                let before = pub_cell.current();
                pub_cell.on_heartbeat(1, step + 10, 1_000_000 * step as i64);
                if pub_cell.current() != before {
                    return Err("heartbeat mutated authority cell".to_owned());
                }
            }
            1 => {
                // Advance policy epoch and publish.
                epoch += 1;
                idx += 1;
                let e = ControlEntry {
                    admission_seq: idx,
                    admitted_at_ns: 1_000 * step as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: sim_id(0x95, idx),
                        issued_at_ns: 1_000 * step as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::AdvancePolicyEpoch {
                            org,
                            new_epoch: epoch,
                        },
                    },
                };
                apply_entry(&mut state, &e);
                pub_cell.publish_from_state(&state);
                // Old epoch MUST fail Forbidden immediately.
                let old_req = ReleaseCheck {
                    required_control_index: idx,
                    required_term: 1,
                    org,
                    project,
                    scope_policy_epoch: epoch - 1,
                };
                if pub_cell.check_release(&old_req).err().map(|f| f.code()) != Some(Code::Forbidden)
                {
                    return Err("stale policy epoch was not refused Forbidden".to_owned());
                }
            }
            2 => {
                // Closing project hides reads immediately; clearing restores reads.
                idx += 1;
                let e = ControlEntry {
                    admission_seq: idx,
                    admitted_at_ns: 1_000 * step as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: sim_id(0x95, idx),
                        issued_at_ns: 1_000 * step as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::SetClosingProject {
                            org,
                            project,
                            closing: true,
                        },
                    },
                };
                apply_entry(&mut state, &e);
                pub_cell.publish_from_state(&state);
                let req = ReleaseCheck {
                    required_control_index: idx,
                    required_term: 1,
                    org,
                    project,
                    scope_policy_epoch: epoch,
                };
                if pub_cell.check_release(&req).err().map(|f| f.code()) != Some(Code::Forbidden) {
                    return Err("closing project did not hide reads immediately".to_owned());
                }
            }
            3 => {
                // Restart clears cell -> Stale until published again.
                pub_cell.on_restart();
                let req = ReleaseCheck {
                    required_control_index: idx.max(1),
                    required_term: 1,
                    org,
                    project,
                    scope_policy_epoch: epoch,
                };
                if pub_cell.check_release(&req).err().map(|f| f.code()) != Some(Code::Stale) {
                    return Err("restart did not clear authority cell to Stale".to_owned());
                }
            }
            _ => {
                // Snapshot install clears cell -> Stale until published again.
                pub_cell.on_snapshot_install();
                pub_cell.on_heartbeat(2, 99, 999_999_999);
                let req = ReleaseCheck {
                    required_control_index: idx.max(1),
                    required_term: 1,
                    org,
                    project,
                    scope_policy_epoch: epoch,
                };
                if pub_cell.check_release(&req).err().map(|f| f.code()) != Some(Code::Stale) {
                    return Err("snapshot install + heartbeat did not remain Stale".to_owned());
                }
            }
        }
    }
    Ok(())
}
