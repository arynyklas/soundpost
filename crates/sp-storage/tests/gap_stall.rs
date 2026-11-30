//! A stalled worker of one group does not hold up the appends and scans of the others (Task 1.8b, Go scenario inventory
//! G5; row `O110-16`; design section 13: the durable ACK bound holds under load).
//!
//! Each seed of the suite stalls one kind of background work of one group on the simulated disk, for as long as the test
//! says: a cut (a sync of the new sealed files blocks), a cut that also merges manifest segments, an erasure (its first
//! sync blocks) and a verification pass (its first read of a sealed file blocks). While it is stalled, every append of
//! the other groups is acknowledged and every scan is served, each within a bound that has nothing to do with the stall;
//! the stalled group is read as before and serves its appends again when the stall ends.

mod erase_support;
mod group_support;
mod read_support;

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_model::{Outcome, RouteSlot};
use sp_sim::{Clock, Suite, World, sim};
use sp_storage::deny::DeletePredicate;
use sp_storage::engine::{Engine, EngineConfig};
use sp_storage::erase_guard::NoGuard;
use sp_storage::scan::ReadLimits;
use sp_storage::sim_suite::{ProbeState, SimEvent};
use sp_storage::store::SharedCrash;

/// How long one operation of another group may take while a worker is stalled: far above what it costs, far below the
/// time a blocked one would take.
const BOUND: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
enum Worker {
    Cut,
    Merge,
    Erase,
    Verify,
}

const WORKERS: [Worker; 4] = [Worker::Cut, Worker::Merge, Worker::Erase, Worker::Verify];

/// Runs `f` on a thread of its own and waits for its answer for at most [`BOUND`]: an operation that a stall blocks
/// is a failure of the test, not a hang.
fn within<T: Send + 'static>(
    what: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        tx.send(f()).ok();
    });
    rx.recv_timeout(BOUND)
        .map_err(|_| format!("{what} did not finish within {BOUND:?} while a worker was stalled"))
}

fn run(seed: u64, worker: Worker) -> Result<(), String> {
    let (disk, _) = sim_disk(seed);
    let clock = clock();
    let states: Vec<Arc<ProbeState>> = (0..64).map(|_| ProbeState::new()).collect();
    let (a, b, c) = (slot(30), slot(31), slot(32));
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let config = EngineConfig {
        dir: "data".to_owned(),
        disks: {
            let (disk, states) = (disk.clone(), states.clone());
            Box::new(move |s: RouteSlot| probe(&disk, &states[usize::from(s.get())]))
        },
        clock: clock.clone(),
        slots: vec![a, b, c],
        limits: limits(),
        incarnation: 1,
        crash: SharedCrash::none(),
        reads: ReadLimits::default(),
        erase_guard: Arc::new(NoGuard),
        on_reply: None,
    };
    let engine: Arc<E> = Engine::open(config).map_err(|e| format!("open: {e}"))?;
    let stalled = states[usize::from(a.get())].clone();

    // the data: rows in the group that is stalled, and what the worker has to work on; the other groups have none yet, so
    // that their files are opened for the first time, cold, while the stall lasts
    let mut no = 0u64;
    let mut acked = 0usize;
    for _ in 0..3 {
        no += 1;
        put(&engine, &t, a, no, 0, 10 * no as i64, no);
        acked += 1;
    }
    match worker {
        Worker::Cut => {}
        Worker::Merge => {
            // many cuts: a merge of four manifest segments follows every fourth, so the cut after 43 is the one that merges;
            // the rows are of another project, so that no scan of the test has to open the many files they make
            let filler = project_tenant(&t, project_id(8));
            for _ in 0..43 {
                no += 1;
                applied(engine.append(
                    &ctx(),
                    &filler.scope(),
                    &batch(
                        &filler,
                        a,
                        no,
                        no,
                        vec![marked(&filler, a, KEEP, no as usize, 10 * no as i64)],
                    ),
                ));
                engine
                    .cut_now(&ctx(), a)
                    .map_err(|e| format!("a cut: {e}"))?
                    .ok_or("nothing to seal")?;
            }
        }
        Worker::Erase => {
            no += 1;
            applied(engine.append(
                &ctx(),
                &dead.scope(),
                &batch(
                    &dead,
                    a,
                    no,
                    no,
                    vec![marked(&dead, a, DEAD, no as usize, 5)],
                ),
            ));
            match engine.deny(
                &ctx(),
                &admin(&t, 1),
                &[DeletePredicate::Project {
                    project: dead.project,
                }],
            ) {
                Outcome::Applied(_) => {}
                other => return Err(format!("the deny was answered {other:?}")),
            }
        }
        Worker::Verify => {
            engine
                .cut_now(&ctx(), a)
                .map_err(|e| format!("a cut: {e}"))?
                .ok_or("nothing to seal")?;
        }
    }
    if matches!(worker, Worker::Cut | Worker::Merge) {
        // unsealed rows for the cut that stalls
        no += 1;
        put(&engine, &t, a, no, 0, 10 * no as i64, no);
        acked += 1;
    }

    // a read opens the handle of a file once, under the domain's disk mutex, behind any blocked fsync of that domain (and
    // of no other), and then reads on its own handle (ruling R-21): one scan before the stall opens them
    {
        let mut warm = engine
            .scan(&ctx(), &t.scope(), everything(&t))
            .map_err(|e| format!("the scan before the stall: {e}"))?;
        drain(&mut warm).map_err(|e| format!("the scan before the stall: {e}"))?;
    }
    // and it did: a stalled group whose rows were sealed has the handle of its sealed file open now. (A cut is answered
    // after its view is published, so this scan reads the sealed file and not the WAL frames the cut replaced; without
    // it the stalled phase would open the file for the first time under the domain's mutex, behind the stall.)
    if matches!(worker, Worker::Merge | Worker::Verify)
        && engine.open_file_handles(a).is_none_or(|open| open == 0)
    {
        return Err(format!(
            "{worker:?}: the scan before the stall opened no sealed file of the stalled group"
        ));
    }
    // the stall
    let release = {
        let stalled = stalled.clone();
        move || {
            stalled.hold_syncs(false);
            stalled.hold_disk_reads(false);
        }
    };
    let mut handle = None;
    match worker {
        Worker::Cut => {
            stalled.hold_syncs(true);
            let engine = engine.clone();
            handle = Some(thread::spawn(move || {
                engine
                    .cut_now(&ctx(), a)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }));
            if !stalled.wait_blocked_syncs(1, WAIT) {
                release();
                return Err(format!("{worker:?}: the cut never reached a sync"));
            }
        }
        Worker::Merge => {
            // the first write of a manifest segment is the cut's, the second is the merge's: blocked there, the stalled
            // worker is the merge (a cut that does not merge never blocks, and the test says so)
            stalled.hold_syncs_where(Some("MANIFEST"), 1);
            let engine = engine.clone();
            handle = Some(thread::spawn(move || {
                match engine.cut_now(&ctx(), a).map_err(|e| e.to_string())? {
                    Some(report)
                        if report.merge_generation.is_some() || report.forced_merges > 0 =>
                    {
                        Ok(())
                    }
                    other => Err(format!("the cut did not merge: {other:?}")),
                }
            }));
            if !stalled.wait_blocked_syncs(1, WAIT) {
                release();
                return Err(format!("{worker:?}: no manifest merge reached its write"));
            }
        }
        Worker::Erase => {
            stalled.hold_syncs(true);
            let (engine, cap) = (engine.clone(), admin(&t, 1));
            handle = Some(thread::spawn(move || {
                engine
                    .erase(&ctx(), &cap, &NoGuard)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }));
            if !stalled.wait_blocked_syncs(1, WAIT) {
                release();
                return Err(format!("{worker:?}: the erasure never reached a sync"));
            }
        }
        Worker::Verify => {
            stalled.hold_disk_reads(true);
            clock.advance_to(clock.now_mono().plus(Duration::from_secs(31)));
            if !stalled.wait_blocked_disk_reads(1, WAIT) {
                release();
                return Err(format!("{worker:?}: the pass never read a file"));
            }
        }
    }

    let judged = (|| -> Result<(), String> {
        // appends of the other groups are acknowledged, one after the other, each within the bound
        for s in [b, c] {
            for _ in 0..12 {
                no += 1;
                let (engine, n) = (engine.clone(), no);
                let outcome = within("an append of another group", move || {
                    engine.append(&ctx(), &t.scope(), &one(&t, s, n, 0, 1_000 + n as i64, n))
                })?;
                if !matches!(outcome, Outcome::Applied(_)) {
                    return Err(format!("{worker:?}: an append was answered {outcome:?}"));
                }
                acked += 1;
            }
        }
        // a healthy group cuts, and its new sealed file is read for the first time, cold, while the other is stalled
        let healthy = engine.clone();
        let cut = within("a cut of a healthy group", move || {
            healthy.cut_now(&ctx(), b).map(|report| report.is_some())
        })?
        .map_err(|e| format!("{worker:?}: the cut of a healthy group answered {e}"))?;
        if !cut {
            return Err(format!("{worker:?}: a healthy group had nothing to seal"));
        }
        // and scans are served, the stalled group's rows included
        let reader = engine.clone();
        let rows = within("a scan", move || {
            let mut scan = reader.scan(&ctx(), &t.scope(), everything(&t))?;
            drain(&mut scan)
        })?
        .map_err(|e| format!("{worker:?}: the scan answered {e}"))?;
        if rows.len() != acked {
            return Err(format!(
                "{worker:?}: the scan returned {} rows, {acked} were acknowledged",
                rows.len()
            ));
        }
        Ok(())
    })();
    release();
    judged?;

    // the stall ends: the worker finishes, and the stalled group serves again
    if let Some(handle) = handle {
        handle
            .join()
            .map_err(|_| "the worker panicked".to_owned())?
            .map_err(|e| format!("{worker:?}: the worker ended with {e}"))?;
    }
    no += 1;
    let (reopened, n) = (engine.clone(), no);
    let outcome = within("an append of the released group", move || {
        reopened.append(&ctx(), &t.scope(), &one(&t, a, n, 0, 2_000, n))
    })?;
    if !matches!(outcome, Outcome::Applied(_)) {
        return Err(format!(
            "{worker:?}: the released group answered {outcome:?}"
        ));
    }
    engine.close().map_err(|e| format!("close: {e}"))?;
    Ok(())
}

fn stall_sweep(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    run(seed, WORKERS[(seed % WORKERS.len() as u64) as usize])
}

// obligation: O110-16, O110-17 kind=sim suite=stall-sim
#[test]
fn appends_and_scans_of_other_groups_continue_while_a_cut_merge_erasure_or_pass_of_one_group_is_stalled()
 {
    let suite = Suite::new("stall-sim", stall_sweep);
    sim::evidence(&suite, 0..4);
}
