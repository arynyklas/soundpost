//! WAL suffix replacement (`Kind::Truncate`) and hard-state commit safety (Task 2.8, row `D7.1-23`).
//!
//! Evidence kinds are named honestly: `a_conflicting_suffix_is_replaced_by_a_durable_truncate_and_recovery_serves_the_replacement`
//! runs under the deterministic simulator (`sp-sim`, suite `wal-truncate-sim`) crashing at every disk operation
//! boundary and replaying the exported `WalApplyAck` truncate schedules against the real `WalCore` and `open`;
//! the remaining tests are production tests of the real code.

mod common;

use std::collections::{BTreeMap, VecDeque};

use common::{Ctl, GENERATION, GROUP, Gate, Json, bytes, open_wal, paths, schedule};
use sp_durablefs::{Domain, DurableDisk, NoCrash};
use sp_model::Code;
use sp_sim::sim;
use sp_sim::{CrashPolicy, DiskConfig, Event, Rng, Seed, SimDisk, Suite, World};
use sp_storage::store::wal_fault;
use sp_storage::wal::{
    Action, AppendError, CoreConfig, Corruption, CreateParams, GroupConfig, GroupError, GroupWal,
    HardState, Input, IoResult, Kind, LogIndex, OpenError, Position, TRUNCATE_LEN, WalCore,
    WalDriver, WalEvent, WalPaths, create, decode, decode_truncate, encode, encode_truncate, open,
    read_frame,
};

fn e(index: u64, term: u64, payload: Vec<u8>) -> Input {
    Input::Entry {
        index,
        term,
        payload,
    }
}

fn h(term: u64, vote: u64, commit: u64) -> Input {
    Input::HardState(HardState { term, vote, commit })
}

fn sim_disk(sector: usize, seed: u64) -> SimDisk {
    SimDisk::standalone(
        DiskConfig {
            sector_size: sector,
            ..DiskConfig::default()
        },
        Seed(seed),
    )
}

fn default_params(base_index: u64, base_term: u64, hard_state: HardState) -> CreateParams {
    CreateParams {
        group: GROUP,
        generation: GENERATION,
        base_index,
        base_term,
        hard_state,
    }
}

/// Drives `actions` to completion through `driver` and `core`, panicking if latched.
fn drain_ok<D: DurableDisk>(
    driver: &mut WalDriver<D, NoCrash>,
    disk: &mut D,
    core: &mut WalCore,
    actions: sp_storage::wal::Actions,
) -> Vec<WalEvent> {
    let events = driver.drain(disk, core, actions);
    for ev in &events {
        if let WalEvent::Latched(l) = ev {
            panic!("WAL latched unexpectedly: {l:?}");
        }
    }
    events
}

/// Replays a truncate-bearing `WalApplyAck` schedule fixture against the real `WalCore`, `WalDriver` and `open`.
fn replay_truncate_schedule(
    world: &mut World<IoResult>,
    sched: &Json,
    p: &WalPaths,
    expect_reopen_ok: bool,
) -> Result<(), String> {
    let unit = world.disk.sector_size() as u32;
    let seg_size = sched
        .get("constants")
        .and_then(|c| c.get("SegSize"))
        .and_then(Json::int)
        .ok_or("schedule missing SegSize")? as u64;
    let segment_bytes = seg_size * u64::from(unit);
    let proven = create(
        &mut world.disk,
        p,
        &CreateParams {
            group: GROUP,
            generation: GENERATION,
            base_index: 0,
            base_term: 0,
            hard_state: HardState::default(),
        },
    )
    .map_err(|e| format!("create: {e}"))?;

    let mut core = Some(WalCore::new(
        CoreConfig {
            incarnation: world.incarnation(),
            segment_bytes,
        },
        &proven,
    ));
    let mut driver = Some(WalDriver::new(p.clone(), NoCrash));
    let mut pending: VecDeque<Action> = VecDeque::new();
    let mut last_expected_batch: BTreeMap<u64, String> = BTreeMap::new();
    let mut certified_expected: BTreeMap<u64, String> = BTreeMap::new();
    let mut pending_batch: BTreeMap<u64, String> = BTreeMap::new();
    let mut next_index = 1u64;
    let mut term = 1u64;
    let mut truncate_in_schedule = false;
    let mut saw_wal_truncate = false;

    let events = sched
        .get("events")
        .and_then(Json::array)
        .ok_or("schedule missing events")?;

    for (n, event) in events.iter().enumerate() {
        let name = event
            .get("ev")
            .and_then(Json::str)
            .ok_or("event missing ev")?;
        let at = format!("event {n} ({name})");
        match name {
            "propose" => {
                let batch = event
                    .get("batch")
                    .and_then(Json::str)
                    .ok_or("propose missing batch")?;
                let input = e(next_index, term, batch.as_bytes().to_vec());
                pending_batch = last_expected_batch.clone();
                pending_batch.insert(next_index, batch.to_owned());
                last_expected_batch.insert(next_index, batch.to_owned());
                next_index += 1;
                let (_, actions) = core
                    .as_mut()
                    .ok_or("no core")?
                    .append(vec![input])
                    .map_err(|e| format!("{at}: {e}"))?;
                pending.extend(actions.actions);
            }
            "truncate_from" => {
                truncate_in_schedule = true;
                let from = event
                    .get("from")
                    .and_then(Json::int)
                    .ok_or("truncate_from missing from")? as u64;
                let batch = event
                    .get("batch")
                    .and_then(Json::str)
                    .ok_or("truncate_from missing batch")?;
                term += 1;
                last_expected_batch.retain(|&idx, _| idx < from);
                last_expected_batch.insert(from, batch.to_owned());
                pending_batch = last_expected_batch.clone();
                next_index = from + 1;
                let (_, actions) = core
                    .as_mut()
                    .ok_or("no core")?
                    .truncate_and_append(from, vec![e(from, term, batch.as_bytes().to_vec())])
                    .map_err(|e| format!("{at}: {e}"))?;
                pending.extend(actions.actions);
            }
            "wal_truncate" => {
                saw_wal_truncate = true;
                // In the real core, Truncate + Entry are combined into one segment Write (or two if rotated).
                // The actual Write action is executed on `wal_write`.
            }
            "wal_write" => {
                // Drain any Rotate/Write actions for the current batch up to Sync.
                while let Some(front) = pending.front() {
                    if matches!(front, Action::Rotate { .. } | Action::Write { .. }) {
                        let action = pending.pop_front().expect("front");
                        let completion = driver
                            .as_mut()
                            .ok_or("no driver")?
                            .execute(&mut world.disk, &action);
                        world.submit(completion.id, completion.result);
                        let delivered = loop {
                            match world.next_event() {
                                Some(Event::Completion(c)) => break c,
                                Some(_) => continue,
                                None => return Err(format!("{at}: completion lost")),
                            }
                        };
                        let next = core.as_mut().ok_or("no core")?.on_completion(delivered);
                        pending.extend(next.actions);
                    } else {
                        break;
                    }
                }
            }
            "wal_sync" => {
                while let Some(front) = pending.front() {
                    if matches!(
                        front,
                        Action::Sync { .. } | Action::Rotate { .. } | Action::Write { .. }
                    ) {
                        let action = pending.pop_front().expect("front");
                        let completion = driver
                            .as_mut()
                            .ok_or("no driver")?
                            .execute(&mut world.disk, &action);
                        world.submit(completion.id, completion.result);
                        let delivered = loop {
                            match world.next_event() {
                                Some(Event::Completion(c)) => break c,
                                Some(_) => continue,
                                None => return Err(format!("{at}: completion lost")),
                            }
                        };
                        let next = core.as_mut().ok_or("no core")?.on_completion(delivered);
                        pending.extend(next.actions);
                    } else {
                        break;
                    }
                }
            }
            "frontier_write" => {
                let action = pending
                    .pop_front()
                    .ok_or_else(|| format!("{at}: expected WriteFrontier"))?;
                if !matches!(action, Action::WriteFrontier { .. }) {
                    return Err(format!("{at}: expected WriteFrontier, got {action:?}"));
                }
                let completion = driver
                    .as_mut()
                    .ok_or("no driver")?
                    .execute(&mut world.disk, &action);
                world.submit(completion.id, completion.result);
                let delivered = loop {
                    match world.next_event() {
                        Some(Event::Completion(c)) => break c,
                        Some(_) => continue,
                        None => return Err(format!("{at}: completion lost")),
                    }
                };
                let next = core.as_mut().ok_or("no core")?.on_completion(delivered);
                pending.extend(next.actions);
            }
            "frontier_sync" => {
                let action = pending
                    .pop_front()
                    .ok_or_else(|| format!("{at}: expected SyncFrontier"))?;
                if !matches!(action, Action::SyncFrontier { .. }) {
                    return Err(format!("{at}: expected SyncFrontier, got {action:?}"));
                }
                let completion = driver
                    .as_mut()
                    .ok_or("no driver")?
                    .execute(&mut world.disk, &action);
                world.submit(completion.id, completion.result);
                let delivered = loop {
                    match world.next_event() {
                        Some(Event::Completion(c)) => break c,
                        Some(_) => continue,
                        None => return Err(format!("{at}: completion lost")),
                    }
                };
                let next = core.as_mut().ok_or("no core")?.on_completion(delivered);
                if next
                    .events
                    .iter()
                    .any(|ev| matches!(ev, WalEvent::Certified { .. }))
                {
                    certified_expected = pending_batch.clone();
                }
                pending.extend(next.actions);
            }
            "crash" => {
                let survive = event
                    .get("survive")
                    .and_then(Json::array)
                    .ok_or("crash missing survive")?;
                let policy = if survive.is_empty() {
                    CrashPolicy::Lose
                } else {
                    // The frontier write survived in the model trace, so recovery must prove the replacement.
                    certified_expected = pending_batch.clone();
                    CrashPolicy::Keep
                };
                let _ = world.crash(policy);
                core = None;
                driver = None;
                pending.clear();
            }
            "reopen" => {
                let rec = open(&mut world.disk, p, GROUP, GENERATION)
                    .map_err(|e| format!("{at}: reopen failed: {e}"))?;
                if !expect_reopen_ok {
                    return Err(format!("{at}: expected reopen failure"));
                }
                // Verify the real recovery serves the replacement, never the old replaced suffix!
                if rec.index.len() != certified_expected.len() {
                    return Err(format!(
                        "{at}: index len {} != expected {}",
                        rec.index.len(),
                        certified_expected.len()
                    ));
                }
                for (&idx, expected_body) in &certified_expected {
                    let loc = rec
                        .index
                        .locator_of(idx)
                        .ok_or_else(|| format!("{at}: missing index {idx}"))?;
                    let frame = read_frame(&mut world.disk, p, rec.proven.unit, &loc)
                        .map_err(|e| format!("{at}: read_frame({idx}): {e}"))?;
                    if frame.payload != expected_body.as_bytes() {
                        return Err(format!(
                            "{at}: index {idx} payload {:?} != expected {:?}",
                            String::from_utf8_lossy(&frame.payload),
                            expected_body
                        ));
                    }
                }
                let _ = (truncate_in_schedule, saw_wal_truncate);
                core = Some(WalCore::from_recovered(
                    CoreConfig {
                        incarnation: world.incarnation(),
                        segment_bytes,
                    },
                    &rec,
                ));
                driver = Some(WalDriver::new(p.clone(), NoCrash));
            }
            _ => {}
        }
    }
    Ok(())
}

/// One seeded simulation run of suffix replacement across every disk operation boundary plus the exported schedules.
fn truncate_sim(world: &mut World<IoResult>) -> Result<(), String> {
    // 1. Replay both exported WalApplyAck truncate schedules against the real WAL core and recovery:
    //    unlike the mutants, the real code writes and syncs Truncate before certifying the frontier and replays it.
    for (name, dir) in [
        ("recovery_ignores_truncate", "w/sched-ign"),
        ("truncate_not_certified_before_append", "w/sched-uncert"),
    ] {
        let sched = schedule(name);
        replay_truncate_schedule(world, &sched, &WalPaths::new(dir), true)?;
    }

    // 2. Seeded multi-step suffix replacement with crashes at every operation boundary.
    let seed = world.seed();
    let mut rng = seed.fork("trunc-sim").rng();
    let sector = if rng.below(2) == 0 { 512 } else { 4096 };
    let tear = rng.below(3) == 0;
    let segment_bytes = sector as u64 * rng.between(1, 3);

    let cfg = DiskConfig {
        sector_size: sector,
        tear_within_sector: tear,
        ..DiskConfig::default()
    };

    // Build initial certified log: committed prefix [1..=commit_at], uncommitted suffix [commit_at+1..=initial_len].
    let commit_at = rng.between(1, 3);
    let initial_len = commit_at + rng.between(1, 3);
    let from = rng.between(commit_at + 1, initial_len);
    let repl_count = rng.between(0, 3); // 0 = pure truncate, 1..=3 = replacement of shorter/equal/longer length

    let mut initial_entries: Vec<(u64, u64, Vec<u8>)> = Vec::new();
    for i in 1..=initial_len {
        let len = rng.between(8, sector as u64) as usize;
        initial_entries.push((i, 1, bytes(&mut rng, len)));
    }
    let mut replacement_entries: Vec<(u64, u64, Vec<u8>)> = Vec::new();
    for k in 0..repl_count {
        let len = rng.between(8, sector as u64) as usize;
        replacement_entries.push((from + k, 2, bytes(&mut rng, len)));
    }

    // Dry run to count exact disk operations of the truncate_and_append batch.
    let dry_ops = {
        let ctl = Ctl::new();
        let mut disk = Gate::new(SimDisk::standalone(cfg.clone(), seed.fork("dry")), &ctl);
        let proven = create(
            &mut disk,
            &paths(),
            &default_params(0, 0, HardState::default()),
        )
        .map_err(|e| format!("dry create: {e}"))?;
        let mut core = WalCore::new(
            CoreConfig {
                incarnation: 1,
                segment_bytes,
            },
            &proven,
        );
        let mut driver = WalDriver::new(paths(), NoCrash);
        let mut init_batch: Vec<Input> = initial_entries
            .iter()
            .map(|(i, t, p)| e(*i, *t, p.clone()))
            .collect();
        init_batch.push(h(1, 1, commit_at));
        let (_, actions) = core.append(init_batch).map_err(|e| format!("init: {e}"))?;
        drain_ok(&mut driver, &mut disk, &mut core, actions);

        ctl.begin(usize::MAX);
        let repl_inputs: Vec<Input> = replacement_entries
            .iter()
            .map(|(i, t, p)| e(*i, *t, p.clone()))
            .collect();
        let (_, actions) = core
            .truncate_and_append(from, repl_inputs)
            .map_err(|e| format!("dry trunc: {e}"))?;
        drain_ok(&mut driver, &mut disk, &mut core, actions);
        ctl.count()
    };

    // Crash at EVERY operation boundary 0..=dry_ops under all three crash policies.
    let mut saw_old = false;
    let mut saw_new = false;
    for cut_op in 0..=dry_ops {
        for policy in [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset] {
            let ctl = Ctl::new();
            let mut disk = Gate::new(
                SimDisk::standalone(cfg.clone(), seed.fork("run").fork(&format!("{cut_op}"))),
                &ctl,
            );
            let proven = create(
                &mut disk,
                &paths(),
                &default_params(0, 0, HardState::default()),
            )
            .map_err(|e| format!("create: {e}"))?;
            let mut core = WalCore::new(
                CoreConfig {
                    incarnation: 1,
                    segment_bytes,
                },
                &proven,
            );
            let mut driver = WalDriver::new(paths(), NoCrash);
            let mut init_batch: Vec<Input> = initial_entries
                .iter()
                .map(|(i, t, p)| e(*i, *t, p.clone()))
                .collect();
            init_batch.push(h(1, 1, commit_at));
            let (_, actions) = core.append(init_batch).map_err(|e| format!("init: {e}"))?;
            drain_ok(&mut driver, &mut disk, &mut core, actions);

            ctl.begin(cut_op);
            let repl_inputs: Vec<Input> = replacement_entries
                .iter()
                .map(|(i, t, p)| e(*i, *t, p.clone()))
                .collect();
            let (_, actions) = core
                .truncate_and_append(from, repl_inputs)
                .map_err(|e| format!("trunc: {e}"))?;
            let _ = driver.drain(&mut disk, &mut core, actions);
            driver.close(&mut disk);

            let mut raw = disk.into_inner();
            raw.crash(policy);

            let rec = match open_wal(&mut raw) {
                Ok(rec) => rec,
                // A device that tears a 512-byte frontier sector despite the R-17 assumption MUST fail closed as
                // Corrupt (never rolling back to the other slot); only possible when `tear` is enabled.
                Err(OpenError::Corrupt(Corruption::FrontierSlot { .. })) if tear => continue,
                Err(e) => return Err(format!("op {cut_op} {policy:?}: reopen failed: {e}")),
            };

            // Expected: EITHER the exact old log (initial_entries) OR the exact replacement log.
            let old_log = &initial_entries;
            let mut new_log: Vec<(u64, u64, Vec<u8>)> = initial_entries
                .iter()
                .filter(|(i, _, _)| *i < from)
                .cloned()
                .collect();
            new_log.extend(replacement_entries.iter().cloned());

            let matches_log = |disk: &mut SimDisk, expected: &[(u64, u64, Vec<u8>)]| -> bool {
                if rec.index.len() != expected.len()
                    || rec.proven.last_index != expected.last().map_or(0, |(i, _, _)| *i)
                {
                    return false;
                }
                for (i, t, body) in expected {
                    if rec.index.term_at(*i) != Some(*t) {
                        return false;
                    }
                    let Some(loc) = rec.index.locator_of(*i) else {
                        return false;
                    };
                    let Ok(frame) = read_frame(disk, &paths(), rec.proven.unit, &loc) else {
                        return false;
                    };
                    if frame.payload != *body || frame.term != *t || frame.index != *i {
                        return false;
                    }
                }
                true
            };

            let is_old = matches_log(&mut raw, old_log);
            let is_new = matches_log(&mut raw, &new_log);
            if !is_old && !is_new {
                return Err(format!(
                    "op {cut_op} {policy:?}: recovered neither old nor replacement (last_index={}, len={})",
                    rec.proven.last_index,
                    rec.index.len()
                ));
            }
            if is_old {
                saw_old = true;
            }
            if is_new {
                saw_new = true;
            }
        }
    }
    if !saw_old || !saw_new {
        return Err(format!(
            "crash sweep must observe both old ({saw_old}) and replacement ({saw_new}) outcomes"
        ));
    }
    Ok(())
}

// obligation: D7.1-23 kind=sim suite=wal-truncate-sim
#[test]
fn a_conflicting_suffix_is_replaced_by_a_durable_truncate_and_recovery_serves_the_replacement() {
    let suite = Suite::new("wal-truncate-sim", truncate_sim);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs >= 16, "expected at least 16 runs, got {runs}");
}

// obligation: D7.1-23
#[test]
fn truncating_at_or_below_the_commit_index_is_refused_as_a_fatal_fault() {
    // Also verify Kind::Truncate frame codec shape & tamper detection.
    let at = Position {
        group: GROUP,
        generation: GENERATION,
        segment: 0,
        offset: 0,
    };
    assert_eq!(encode_truncate(42).len(), TRUNCATE_LEN);
    assert_eq!(decode_truncate(&encode_truncate(42)), Some(42));
    assert_eq!(decode_truncate(&[1, 2, 3]), None);
    assert!(encode(at, Kind::Truncate, 41, 1, 0, &[1, 2, 3], 4096).is_err());
    let encoded = encode(at, Kind::Truncate, 41, 1, 0, &encode_truncate(42), 4096).expect("encode");
    let decoded = decode(&encoded, at, 4096).expect("decode");
    assert_eq!(decoded.kind, Kind::Truncate);
    assert_eq!(decode_truncate(&decoded.payload), Some(42));
    for i in 0..encoded.len() {
        let mut bad = encoded.clone();
        bad[i] ^= 0x04;
        assert!(decode(&bad, at, 4096).is_err(), "flipped byte {i} accepted");
    }

    // Build a WAL with base=5, entries 6..=9, commit=7.
    let disk = sim_disk(4096, 801);
    let domain = Domain::open(disk, "w").expect("domain");
    let mut wal = GroupWal::open(
        domain.disk(),
        "wal-3",
        GroupConfig {
            group: GROUP,
            generation: GENERATION,
            incarnation: 1,
            segment_bytes: 16 * 4096,
        },
    )
    .expect("open");
    wal.create(
        5,
        1,
        HardState {
            term: 1,
            vote: 1,
            commit: 5,
        },
    )
    .expect("create");
    wal.append(vec![
        e(6, 1, b"six".to_vec()),
        e(7, 1, b"seven".to_vec()),
        e(8, 1, b"eight".to_vec()),
        e(9, 1, b"nine".to_vec()),
        h(1, 1, 7),
    ])
    .expect("append");

    // Every from <= commit (7) or <= base_index (5) or 0 must be refused with TruncatesCommitted.
    for bad_from in [0u64, 1, 5, 6, 7] {
        let err = wal
            .truncate_and_append(bad_from, vec![e(bad_from.max(1), 2, b"bad".to_vec())])
            .expect_err("must refuse truncating committed");
        assert!(
            matches!(
                err,
                GroupError::Append(AppendError::TruncatesCommitted { from, commit })
                if from == bad_from && commit >= 7
            ),
            "bad_from={bad_from}: got {err:?}"
        );
        // Mapped to a fatal non-retryable fault at the store boundary.
        let fault = wal_fault(err);
        assert_eq!(fault.code(), Code::Corrupt);
        assert!(!fault.retryable());
    }

    // Verify committed prefix and uncommitted suffix remain completely intact after refused attempts.
    assert_eq!(wal.log_index().expect("index").last_index(), 9);
    assert_eq!(wal.log_index().expect("index").term_at(7), Some(1));

    // Truncating strictly above commit (from = 8) succeeds.
    wal.truncate_and_append(8, vec![e(8, 2, b"eight-new".to_vec())])
        .expect("truncate above commit");
    let idx = wal.log_index().expect("index");
    assert_eq!(idx.last_index(), 8);
    assert_eq!(idx.term_at(7), Some(1));
    assert_eq!(idx.term_at(8), Some(2));
    assert_eq!(idx.locator_of(9), None);
}

// obligation: D7.1-23
#[test]
fn a_crash_between_the_truncate_and_the_new_entries_leaves_the_old_suffix_or_the_whole_replacement()
{
    // Segment size = 1 sector (512B), so Truncate{from=2} lands in one segment and each new entry rotates into its own!
    let sector = 512usize;
    let segment_bytes = sector as u64;
    let setup = |seed: u64| {
        let ctl = Ctl::new();
        let mut disk = Gate::new(sim_disk(sector, seed), &ctl);
        let proven = create(
            &mut disk,
            &paths(),
            &default_params(0, 0, HardState::default()),
        )
        .expect("create");
        let mut core = WalCore::new(
            CoreConfig {
                incarnation: 1,
                segment_bytes,
            },
            &proven,
        );
        let mut driver = WalDriver::new(paths(), NoCrash);
        let (_, actions) = core
            .append(vec![
                e(1, 1, b"committed-1".to_vec()),
                e(2, 1, b"old-2".to_vec()),
                e(3, 1, b"old-3".to_vec()),
                h(1, 1, 1),
            ])
            .expect("append");
        drain_ok(&mut driver, &mut disk, &mut core, actions);
        (ctl, disk, core, driver)
    };

    // Dry run to count all ops of truncate_and_append(2, [e(2,2), e(3,2), e(4,2)]).
    let total_ops = {
        let (ctl, mut disk, mut core, mut driver) = setup(900);
        ctl.begin(usize::MAX);
        let (_, actions) = core
            .truncate_and_append(
                2,
                vec![
                    e(2, 2, b"new-2".to_vec()),
                    e(3, 2, b"new-3".to_vec()),
                    e(4, 2, b"new-4".to_vec()),
                ],
            )
            .expect("trunc");
        drain_ok(&mut driver, &mut disk, &mut core, actions);
        ctl.count()
    };
    assert!(
        total_ops >= 8,
        "multi-segment truncate_and_append must span multiple rotations/writes/syncs: {total_ops}"
    );

    let mut saw_old = 0usize;
    let mut saw_new = 0usize;
    for cut_op in 0..=total_ops {
        for policy in [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset] {
            let (ctl, mut disk, mut core, mut driver) = setup(900 + cut_op as u64);
            ctl.begin(cut_op);
            let (_, actions) = core
                .truncate_and_append(
                    2,
                    vec![
                        e(2, 2, b"new-2".to_vec()),
                        e(3, 2, b"new-3".to_vec()),
                        e(4, 2, b"new-4".to_vec()),
                    ],
                )
                .expect("trunc");
            let _ = driver.drain(&mut disk, &mut core, actions);
            driver.close(&mut disk);
            let mut raw = disk.into_inner();
            raw.crash(policy);

            let rec = open_wal(&mut raw).expect("reopen must never fail on honest crash");
            let read = |d: &mut SimDisk, idx: u64| {
                let loc = rec.index.locator_of(idx).expect("locator");
                read_frame(d, &paths(), rec.proven.unit, &loc)
                    .expect("read")
                    .payload
            };
            assert_eq!(read(&mut raw, 1), b"committed-1");
            match rec.proven.last_index {
                3 => {
                    // Intact OLD suffix.
                    assert_eq!(rec.index.len(), 3);
                    assert_eq!(rec.index.term_at(2), Some(1));
                    assert_eq!(rec.index.term_at(3), Some(1));
                    assert_eq!(read(&mut raw, 2), b"old-2");
                    assert_eq!(read(&mut raw, 3), b"old-3");
                    saw_old += 1;
                }
                4 => {
                    // Intact WHOLE replacement.
                    assert_eq!(rec.index.len(), 4);
                    assert_eq!(rec.index.term_at(2), Some(2));
                    assert_eq!(rec.index.term_at(3), Some(2));
                    assert_eq!(rec.index.term_at(4), Some(2));
                    assert_eq!(read(&mut raw, 2), b"new-2");
                    assert_eq!(read(&mut raw, 3), b"new-3");
                    assert_eq!(read(&mut raw, 4), b"new-4");
                    saw_new += 1;
                }
                other => panic!(
                    "op {cut_op} {policy:?}: half-applied truncate! last_index={other} (expected 3 or 4)"
                ),
            }
        }
    }
    assert!(saw_old > 0 && saw_new > 0, "old={saw_old} new={saw_new}");
}

// obligation: D7.1-23
#[test]
fn replaced_frames_are_never_served_or_counted() {
    let disk = sim_disk(4096, 950);
    let domain = Domain::open(disk, "w").expect("domain");
    let cfg = GroupConfig {
        group: GROUP,
        generation: GENERATION,
        incarnation: 1,
        segment_bytes: 4096, // rotate every frame
    };
    let mut wal = GroupWal::open(domain.disk(), "wal-3", cfg).expect("open");
    wal.create(0, 0, HardState::default()).expect("create");
    wal.append(vec![
        e(1, 1, b"keep-1".to_vec()),
        e(2, 1, b"replaced-2a".to_vec()),
        e(3, 1, b"replaced-3a".to_vec()),
        e(4, 1, b"replaced-4a".to_vec()),
        h(1, 1, 1),
    ])
    .expect("append initial");

    let old_loc_2 = wal.log_index().expect("idx").locator_of(2).expect("loc 2");
    let old_loc_3 = wal.log_index().expect("idx").locator_of(3).expect("loc 3");

    // Replace [2..=4] with a SHORTER replacement [2..=2] in term 2, then replace [2..=2] again with [2..=3] in term 3.
    wal.truncate_and_append(2, vec![e(2, 2, b"replaced-2b".to_vec())])
        .expect("first truncate");
    {
        let idx = wal.log_index().expect("idx");
        assert_eq!(idx.len(), 2, "only live canonical entries are counted");
        assert_eq!(idx.last_index(), 2);
        assert_eq!(idx.term_at(2), Some(2));
        assert_eq!(idx.term_at(3), None);
        assert_eq!(idx.locator_of(3), None);
        assert_eq!(idx.locator_of(4), None);
        assert_ne!(idx.locator_of(2), Some(old_loc_2));
    }

    wal.truncate_and_append(
        2,
        vec![
            e(2, 3, b"final-2".to_vec()),
            e(3, 3, b"final-3".to_vec()),
            h(3, 2, 3),
        ],
    )
    .expect("second truncate");
    {
        let idx = wal.log_index().expect("idx");
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.last_index(), 3);
        assert_eq!(idx.term_at(1), Some(1));
        assert_eq!(idx.term_at(2), Some(3));
        assert_eq!(idx.term_at(3), Some(3));
        assert_eq!(idx.term_at(4), None);
        assert_ne!(idx.locator_of(2), Some(old_loc_2));
        assert_ne!(idx.locator_of(3), Some(old_loc_3));
    }
    drop(wal);

    // Reopen through WalIo + WalReader and verify neither `entries()` nor `LogIndex` serves any replaced frame.
    let mut io = sp_storage::wal::WalIo::open(
        domain.disk(),
        "wal-3",
        GroupConfig {
            incarnation: 2,
            ..cfg
        },
    )
    .expect("io open");
    let rec = io.recover().expect("recover");
    assert_eq!(rec.proven.last_index, 3);
    assert_eq!(rec.proven.last_term, 3);
    assert_eq!(rec.index.len(), 3);
    assert_eq!(rec.index.first_index(), 1);
    assert_eq!(rec.index.last_index(), 3);
    assert_eq!(rec.index.term_at(4), None);
    assert_eq!(rec.index.locator_of(4), None);

    let reader = io.reader().expect("reader");
    let scanned = reader.entries(0, 3).expect("entries");
    assert_eq!(scanned.len(), 3, "replaced frames must never be served");
    assert_eq!(scanned[0].1.payload, b"keep-1");
    assert_eq!(scanned[1].1.payload, b"final-2");
    assert_eq!(scanned[2].1.payload, b"final-3");
    assert_eq!(scanned[1].0.term, 3);
    assert_eq!(scanned[2].0.term, 3);

    // Verify `LogIndex` itself prevents serving anything outside canonical entries.
    let canonical: LogIndex = rec.index;
    for i in 1..=3 {
        let loc = canonical.locator_of(i).expect("loc");
        let f = reader.read_frame(&loc).expect("read");
        assert_eq!(f.payload, scanned[(i - 1) as usize].1.payload);
    }
    assert!(canonical.locator_of(4).is_none());

    // Coalesced `append` + `truncate_and_append` in one group commit must never emit replaced entries in Certified.
    let mut disk2 = sim_disk(512, 951);
    let proven2 = create(
        &mut disk2,
        &paths(),
        &default_params(0, 0, HardState::default()),
    )
    .expect("create");
    let mut core2 = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &proven2,
    );
    let mut driver2 = WalDriver::new(paths(), NoCrash);
    let (_, first) = core2.append(vec![e(1, 1, b"keep-1".to_vec())]).expect("b1");
    let (_, q2) = core2
        .append(vec![e(2, 1, b"replaced-2".to_vec())])
        .expect("b2");
    assert!(q2.actions.is_empty());
    let (_, q3) = core2
        .truncate_and_append(2, vec![e(2, 2, b"canonical-2".to_vec())])
        .expect("b3");
    assert!(q3.actions.is_empty());
    for ev in driver2.drain(&mut disk2, &mut core2, first) {
        if let WalEvent::Certified { frames, .. } = ev {
            for f in frames {
                if f.kind == Kind::Entry && f.locator.index == 2 {
                    assert_eq!(
                        f.locator.term, 2,
                        "replaced Entry(index=2, term=1) must never be emitted in WalEvent::Certified"
                    );
                }
            }
        }
    }
    driver2.close(&mut disk2);
}
