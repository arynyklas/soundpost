//! The metadata store (Task 1.5): the write-set bound, durability on return, crash consistency between any two backend
//! calls and at the process-kill point `meta_committed`, and a latched store after a backend sync error.

mod meta_support;

use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use meta_support::{
    CHILD, Dom, Model, Run, Store, Universe, Write, allowed, applied, commit_writes, crash_at,
    domain_on, drive, matches, matches_one_of, plan, public_signatures, receipt, receipt_key,
    sim_disk, sim_disk_torn, states, universe, who, words,
};
use sp_durablefs::KillHarness;
use sp_sim::{CrashPolicy, Disk, Rng, Seed, SimDisk, Suite, World, sim};
use sp_storage::meta::{
    APPLIED_KEY_LEN, APPLIED_LEN, DENY_KEY_LEN, DENY_LEN, MetaError, ORG_EPOCH_KEY_LEN,
    ORG_EPOCH_LEN, OUTCOME_KEY_LEN, OUTCOME_LEN, OrgEpoch, Outcome, OutcomeKind, RECEIPT_KEY_LEN,
    RECEIPT_LEN, TOMBSTONE_KEY_LEN, TOMBSTONE_LEN,
};

const PAGE: u64 = 4096;

const POLICIES: [CrashPolicy; 4] = [
    CrashPolicy::Lose,
    CrashPolicy::Keep,
    CrashPolicy::Subset,
    CrashPolicy::Subset,
];

fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------------------------
// The write-set bound

/// What a run of receipt commits submitted to the disk.
struct Measured {
    average: f64,
    max: u64,
    min: u64,
    /// The height of the `receipts` tree at the end.
    height: u32,
    receipts: u64,
    /// The fewest and the most `sync_data` calls on the database file in one measured commit.
    syncs: (u64, u64),
}

/// `prior` receipts are loaded (500 to a commit, random slots and random 128-bit batch IDs, as an ingest path draws
/// them), one reader is pinned on that state, and then `samples` commits of one receipt and one applied cursor are made
/// while the reader stays pinned (nothing it can reach is reused, the worst case for the file). The bytes each
/// commit handed to the backend are the disk's `bytes_submitted` difference.
fn measure(prior: usize, samples: usize) -> Measured {
    let (dom, ctl) = domain_on(sim_disk(4096, 5));
    let probe = dom.disk();
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    let mut rng = Seed(77).fork("bytes").rng();
    let who = who(&mut rng);
    let mut index = 0u64;
    let mut loaded = 0usize;
    while loaded < prior {
        let n = (prior - loaded).min(500);
        store
            .commit(|tx| {
                for _ in 0..n {
                    index += 1;
                    let key = receipt_key(&mut rng, &who);
                    let value = receipt(&mut rng, &who, index);
                    tx.put_receipt(&key, &value)?;
                }
                tx.set_applied(&who.group, applied(index))
            })
            .expect("load");
        loaded += n;
    }
    let pinned = store.snapshot().expect("pin a reader");
    let mut bytes = Vec::new();
    let mut syncs = Vec::new();
    for _ in 0..samples {
        ctl.begin(usize::MAX);
        let before = probe.bytes_submitted();
        store
            .commit(|tx| {
                index += 1;
                let key = receipt_key(&mut rng, &who);
                let value = receipt(&mut rng, &who, index);
                tx.put_receipt(&key, &value)?;
                tx.set_applied(&who.group, applied(index))
            })
            .expect("measured commit");
        bytes.push(probe.bytes_submitted() - before);
        syncs.push(
            ctl.log()
                .iter()
                .filter(|line| line.starts_with("sync_data w/meta/meta.redb"))
                .count() as u64,
        );
    }
    let shapes = store
        .snapshot()
        .expect("snapshot")
        .shapes()
        .expect("shapes");
    drop(pinned);
    Measured {
        average: bytes.iter().sum::<u64>() as f64 / bytes.len() as f64,
        max: bytes.iter().copied().max().unwrap_or(0),
        min: bytes.iter().copied().min().unwrap_or(0),
        height: shapes[1].tree_height,
        receipts: shapes[1].entries,
        syncs: (
            syncs.iter().copied().min().unwrap_or(0),
            syncs.iter().copied().max().unwrap_or(0),
        ),
    }
}

/// The pages besides the two user paths that a commit writes: the system table tree's path to the `receipts` and
/// `applied` roots, the record of the freed pages, the allocator bookkeeping and the two header writes of the
/// two-phase publication. A constant: measured as the bytes of a commit less its two user paths, it is 4.2 to 5.2 pages
/// whether the table holds 1,000 or 100,000 receipts (largest commit seen: 9.2 pages at height 3, 10.2 at height 4);
/// the bound allows 6.
const SYSTEM_PAGES: u64 = 6;

/// The user paths of the commit: one root-to-leaf path of `receipts` (its tree height), one of `applied` (one page: the
/// table holds one group).
const APPLIED_PAGES: u64 = 1;

// obligation: O83-1
#[test]
fn metadata_bytes_per_commit_are_bounded_and_independent_of_history() {
    let small = measure(1_000, 100);
    let large = measure(100_000, 100);
    println!(
        "metadata bytes submitted per receipt commit (one pinned reader): {} prior receipts -> avg {:.0} B (min {}, max {}, \
         receipts tree height {}, syncs of the database file per commit {}..={}); {} prior receipts -> avg {:.0} B (min {}, max {}, \
         receipts tree height {}, syncs {}..={}); ratio {:.3}",
        small.receipts - 100,
        small.average,
        small.min,
        small.max,
        small.height,
        small.syncs.0,
        small.syncs.1,
        large.receipts - 100,
        large.average,
        large.min,
        large.max,
        large.height,
        large.syncs.0,
        large.syncs.1,
        large.average / small.average
    );
    assert!(
        large.receipts >= 100_100 && small.receipts >= 1_100,
        "the loads did not happen"
    );
    let ratio = large.average / small.average;
    assert!(
        ratio < 1.25 && ratio > 1.0 / 1.25,
        "the bytes per commit differ by {ratio:.3}x between 1,000 and 100,000 prior receipts"
    );
    // One root-to-leaf path per written table plus a constant (decision D83): the same bound holds at both sizes,
    // each with its own tree height.
    for (name, m) in [("1,000", &small), ("100,000", &large)] {
        let ceiling = (u64::from(m.height) + APPLIED_PAGES + SYSTEM_PAGES) * PAGE;
        assert!(
            m.max <= ceiling,
            "{name} prior receipts: a commit submitted {} bytes, above {ceiling} (height {} + {APPLIED_PAGES} + {SYSTEM_PAGES} pages)",
            m.max,
            m.height
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Durable on return, and crash consistency between any two backend calls

/// Drives the first `n` commits of `plan` on a fresh store, then the process dies: every later operation is refused,
/// without effect, and the store is dropped.
fn commits_then_death(sector: usize, seed: u64, plan: &[Vec<Write>], n: usize) -> SimDisk {
    let (dom, ctl) = domain_on(sim_disk(sector, seed));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    for writes in &plan[..n] {
        commit_writes(&mut store, writes).expect("commit");
    }
    ctl.die();
    drop(store);
    let gate = dom
        .into_disk()
        .unwrap_or_else(|_| panic!("a handle outlived the store"));
    gate.into_inner()
}

// obligation: D7.1-7
#[test]
fn a_commit_is_durable_after_return() {
    for sector in [512usize, 4096] {
        for seed in 0..6u64 {
            let plan = plan(seed, 3, 25 + 11 * seed as usize);
            let states = states(&plan);
            let universe = universe(&plan);
            for (n, expected) in states.iter().enumerate().skip(1) {
                for (i, policy) in POLICIES.into_iter().enumerate() {
                    // The call returned and the process was killed right after; the power then fails and everything
                    // that was not synced is lost, kept, or kept in part.
                    let mut sim = commits_then_death(sector, seed * 10 + i as u64, &plan, n);
                    sim.crash(policy);
                    let (dom, _ctl) = domain_on(sim);
                    let store = Store::open(dom.disk(), CHILD).unwrap_or_else(|e| {
                        panic!("sector {sector}, seed {seed}, {n} commits, {policy:?}: reopen: {e}")
                    });
                    let snap = store.snapshot().expect("snapshot");
                    matches(&snap, expected, &universe).unwrap_or_else(|why| {
                        panic!(
                            "sector {sector}, seed {seed}: after {n} returned commits and {policy:?}: {why}"
                        )
                    });
                }
            }
        }
    }
}

/// Opens the store of `dom`, checks that it holds one of the `candidates`, carries on with the rest of the plan,
/// closes, reopens and checks the final state. Returns the state the store was found in.
fn verify_on(
    dom: &Dom,
    plan: &[Vec<Write>],
    states: &[Model],
    universe: &Universe,
    candidates: &[usize],
    at: &str,
) -> Result<usize, String> {
    let mut store =
        Store::open(dom.disk(), CHILD).map_err(|e| format!("{at}: the reopen refused: {e}"))?;
    let snap = store
        .snapshot()
        .map_err(|e| format!("{at}: snapshot: {e}"))?;
    let which = matches_one_of(&snap, states, candidates, universe)
        .map_err(|why| format!("{at}: {why}"))?;
    drop(snap);
    // The restart carries on, and everything it commits stays.
    for writes in &plan[which..] {
        commit_writes(&mut store, writes)
            .map_err(|e| format!("{at}: commit after the restart: {e}"))?;
    }
    store.close().map_err(|e| format!("{at}: close: {e}"))?;
    let store = Store::open(dom.disk(), CHILD).map_err(|e| format!("{at}: second reopen: {e}"))?;
    let snap = store
        .snapshot()
        .map_err(|e| format!("{at}: snapshot: {e}"))?;
    matches(&snap, &states[plan.len()], universe)
        .map_err(|why| format!("{at}: after the restart's commits: {why}"))?;
    Ok(which)
}

fn reopen_and_verify(
    sim: SimDisk,
    plan: &[Vec<Write>],
    states: &[Model],
    universe: &Universe,
    candidates: &[usize],
    at: &str,
) -> Result<usize, String> {
    let (dom, _ctl) = domain_on(sim);
    verify_on(&dom, plan, states, universe, candidates, at)
}

/// A reopen that is itself killed at its `j`-th operation, then power loss, then a complete reopen: whatever state a
/// completed (interrupted) reopen showed is still there afterwards, and the final state is one of the candidates.
#[allow(clippy::too_many_arguments)]
fn nested_crash(
    sector: usize,
    tear: bool,
    seed: Seed,
    k: usize,
    plan: &[Vec<Write>],
    states: &[Model],
    universe: &Universe,
) -> Result<(), String> {
    let first = CrashPolicy::Subset;
    let (sim, run) = crash_at(sector, tear, seed, &format!("nested{k}"), k, first, plan)?;
    let candidates = allowed(&run);
    // How many operations a reopen makes.
    let (dom, ctl) = domain_on(sim);
    ctl.begin(usize::MAX);
    drop(Store::open(dom.disk(), CHILD).map_err(|e| format!("nested {k}: dry reopen: {e}"))?);
    let reopen_ops = ctl.count();
    drop(dom);
    for j in 0..=reopen_ops {
        let at = format!(
            "boundary {k}, the reopen killed at operation {j} of {reopen_ops}, sector {sector}, tear {tear}"
        );
        let (sim, _) = crash_at(sector, tear, seed, &format!("nested{k}"), k, first, plan)?;
        let (dom, ctl) = domain_on(sim);
        ctl.begin(j);
        let mut seen = None;
        if let Ok(store) = Store::open(dom.disk(), CHILD) {
            // The open completed: what it shows is certified, and must survive a power loss.
            let snap = store
                .snapshot()
                .map_err(|e| format!("{at}: snapshot: {e}"))?;
            seen = Some(
                matches_one_of(&snap, states, &candidates, universe)
                    .map_err(|why| format!("{at}: {why}"))?,
            );
        }
        let gate = dom
            .into_disk()
            .map_err(|_| format!("{at}: a handle outlived the store"))?;
        let mut sim = gate.into_inner();
        sim.crash(if j % 2 == 0 {
            CrashPolicy::Lose
        } else {
            CrashPolicy::Subset
        });
        let found = reopen_and_verify(sim, plan, states, universe, &candidates, &at)?;
        if let Some(seen) = seen
            && seen != found
        {
            return Err(format!(
                "{at}: a reopen showed state {seen}, a later power loss left state {found}"
            ));
        }
    }
    Ok(())
}

fn crash_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let mut rng = seed.fork("scenario").rng();
    let sector = if rng.below(2) == 0 { 512 } else { 4096 };
    let tear = rng.below(3) == 0;
    let plan = plan(seed.0, 3, 30 + rng.below(40) as usize);
    let states = states(&plan);
    let universe = universe(&plan);

    // A dry run: how many operations creating the database, three commits and a close take.
    let (dom, ctl) = domain_on(sim_disk_torn(sector, tear, seed.fork("dry").0));
    ctl.begin(usize::MAX);
    let run = drive(&dom, &plan);
    if !run.closed || run.returned != plan.len() {
        return Err(format!("the dry run ended at {run:?}"));
    }
    let total = ctl.count();
    drop(dom);

    for k in 0..=total {
        for (i, policy) in POLICIES.into_iter().enumerate() {
            let at = format!(
                "boundary {k} of {total}, policy {policy:?} #{i}, sector {sector}, tear {tear}"
            );
            let (sim, run) = crash_at(sector, tear, seed, &format!("k{k}p{i}"), k, policy, &plan)?;
            if (k < total) == run.closed {
                return Err(format!("{at}: the run reached {run:?}"));
            }
            let candidates = allowed(&run);
            reopen_and_verify(sim, &plan, &states, &universe, &candidates, &at)?;
        }
    }
    // A reopen interrupted at every one of its operations, after a crash in the middle of creation, of the first
    // commit, of a later one and of the close.
    for k in [
        total / 8,
        total / 3,
        total / 2,
        total - total / 6,
        total - 1,
    ] {
        nested_crash(sector, tear, seed, k, &plan, &states, &universe)?;
    }
    Ok(())
}

// obligation: D7.1-6 kind=sim suite=meta-crash-sim
#[test]
fn a_crash_between_any_two_backend_calls_reopens_all_old_or_all_new() {
    let suite = Suite::new("meta-crash-sim", crash_sweep);
    sim::evidence(&suite, 0..16);
}

// ---------------------------------------------------------------------------------------------------------------
// A backend sync error

fn sync_sweep(world: &mut World<()>) -> Result<(), String> {
    sync_sweep_with(world, false)
}

fn sync_sweep_with(world: &mut World<()>, persists: bool) -> Result<(), String> {
    let seed = world.seed();
    let mut rng = seed.fork("scenario").rng();
    let sector = if rng.below(2) == 0 { 512 } else { 4096 };
    let tear = rng.below(3) == 0;
    let plan = plan(seed.0, 3, 30 + rng.below(30) as usize);
    let states = states(&plan);
    let universe = universe(&plan);

    let (dom, ctl) = domain_on(sim_disk_torn(sector, tear, seed.fork("dry").0));
    ctl.begin(usize::MAX);
    let run = drive(&dom, &plan);
    if !run.closed || run.returned != plan.len() {
        return Err(format!("the dry run ended at {run:?}"));
    }
    let total = ctl.count();
    // The operations to fail: every one, or (a sync that takes effect and then reports an error) every sync.
    let operations: Vec<usize> = if persists {
        ctl.log()
            .iter()
            .enumerate()
            .filter(|(_, line)| line.starts_with("sync_"))
            .map(|(i, _)| i)
            .collect()
    } else {
        (0..total).collect()
    };
    drop(dom);

    for k in operations {
        for (i, policy) in POLICIES.into_iter().enumerate() {
            let at = format!(
                "operation {k} of {total} {}, policy {policy:?} #{i}, sector {sector}, tear {tear}",
                if persists {
                    "persists and then fails"
                } else {
                    "fails"
                }
            );
            let (dom, ctl) = domain_on(sim_disk_torn(
                sector,
                tear,
                seed.fork(&format!("k{k}p{i}")).0,
            ));
            if persists {
                ctl.begin_persisting_failure(k);
            } else {
                ctl.begin_failing(k);
            }

            // The scenario, keeping the store alive when a commit fails.
            let mut run = Run {
                opened: false,
                returned: 0,
                failed_commit: false,
                closed: false,
            };
            let mut kept: Option<Store> = None;
            if let Ok(mut store) = Store::open(dom.disk(), CHILD) {
                run.opened = true;
                for writes in &plan {
                    match commit_writes(&mut store, writes) {
                        Ok(()) => {
                            // A failed operation latched the domain: no commit may be reported durable after it.
                            if dom.is_latched() {
                                return Err(format!(
                                    "{at}: commit {} returned Ok on a latched domain",
                                    run.returned
                                ));
                            }
                            run.returned += 1;
                        }
                        Err(fault) => {
                            if !fault.latched() || fault.retryable() {
                                return Err(format!(
                                    "{at}: the failed commit is {fault:?}, not a latched, final fault"
                                ));
                            }
                            run.failed_commit = true;
                            break;
                        }
                    }
                }
                if run.failed_commit {
                    kept = Some(store);
                } else {
                    run.closed = store.close().is_ok();
                }
            }
            // A failed operation latched the whole domain before its error was returned.
            if !dom.is_latched() {
                return Err(format!(
                    "{at}: the domain is not latched after the failure ({run:?})"
                ));
            }
            if let Some(mut store) = kept {
                let after_failure = ctl.count();
                if !store.is_latched() {
                    return Err(format!(
                        "{at}: the store is not latched after its failed commit"
                    ));
                }
                match commit_writes(&mut store, &plan[run.returned]) {
                    Err(fault) if fault.latched() => {}
                    other => {
                        return Err(format!("{at}: a latched store committed again: {other:?}"));
                    }
                }
                if store.snapshot().is_ok() {
                    return Err(format!("{at}: a latched store served a snapshot"));
                }
                // Dropping it shuts `redb` down, which writes and syncs when it can: none of it reaches the disk.
                drop(store.into_disk());
                if ctl.count() != after_failure {
                    return Err(format!(
                        "{at}: a latched store touched the disk: {} operations after the latch",
                        ctl.count() - after_failure
                    ));
                }
            }
            // The failed sync left any state: power fails (or not), and the operator acknowledges after the reboot.
            let gate = dom
                .into_disk()
                .map_err(|_| format!("{at}: a handle outlived the store"))?;
            let mut sim = gate.into_inner();
            sim.crash(policy);
            let (dom, _ctl) = domain_on(sim);
            match Store::open(dom.disk(), CHILD) {
                Err(MetaError::NeedsAcknowledgement) => {}
                other => {
                    return Err(format!(
                        "{at}: a latched domain opened without an acknowledgement: {:?}",
                        other.map(|_| ())
                    ));
                }
            }
            dom.acknowledge_uncertain()
                .map_err(|e| format!("{at}: acknowledge: {e}"))?;
            verify_on(&dom, &plan, &states, &universe, &allowed(&run), &at)?;
        }
    }
    Ok(())
}

// obligation: D7.1-8 kind=sim suite=meta-sync-sim
#[test]
fn a_backend_sync_error_latches_the_store_and_a_fresh_reopen_sees_all_old_or_all_new() {
    let suite = Suite::new("meta-sync-sim", sync_sweep);
    sim::evidence(&suite, 0..16);
}

fn persisted_sync_sweep(world: &mut World<()>) -> Result<(), String> {
    sync_sweep_with(world, true)
}

// obligation: I-meta-14 kind=sim suite=meta-sync-persist-sim
#[test]
fn a_sync_that_persists_and_then_reports_failure_latches_and_is_never_reported_as_success() {
    let suite = Suite::new("meta-sync-persist-sim", persisted_sync_sweep);
    sim::evidence(&suite, 0..16);
}

// ---------------------------------------------------------------------------------------------------------------
// Process kill

/// The crash child of the process-kill test, and the plan both sides know.
mod kill {
    use super::*;
    #[cfg(target_os = "linux")]
    use sp_durablefs::{Domain, HookCrash, LinuxDisk, child_scenario, report_result};
    #[cfg(target_os = "linux")]
    use sp_storage::meta::MetaStore;

    /// Six commits of 30 receipts and the rest of a plan, for a variant.
    pub fn kill_plan(variant: u64) -> Vec<Vec<Write>> {
        plan(500 + variant, 6, 30)
    }

    #[cfg(target_os = "linux")]
    fn blocked_run(root: &str, point: &str, occurrence: usize, variant: u64) -> Result<(), String> {
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let domain = Domain::open(disk, "w").map_err(|e| e.to_string())?;
        let hook = HookCrash::at_occurrence(point, occurrence, std::io::stdout());
        let mut store =
            MetaStore::open_with_crash(domain.disk(), CHILD, hook).map_err(|e| e.to_string())?;
        for writes in &kill_plan(variant) {
            commit_writes(&mut store, writes).map_err(|e| e.to_string())?;
        }
        Err(format!("the plan ended before {point} #{occurrence}"))
    }

    /// A fresh process: the store holds exactly state `expected`, it carries on, and everything stays.
    #[cfg(target_os = "linux")]
    fn check(root: &str, variant: u64, expected: usize) -> Result<String, String> {
        let plan = kill_plan(variant);
        let states = states(&plan);
        let universe = universe(&plan);
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let domain = Domain::open(disk, "w").map_err(|e| e.to_string())?;
        let mut store = MetaStore::open(domain.disk(), CHILD).map_err(|e| e.to_string())?;
        let snap = store.snapshot().map_err(|e| e.to_string())?;
        matches(&snap, &states[expected], &universe)
            .map_err(|why| format!("state {expected}: {why}"))?;
        drop(snap);
        for writes in &plan[expected..] {
            commit_writes(&mut store, writes).map_err(|e| e.to_string())?;
        }
        store.close().map_err(|e| e.to_string())?;
        let store = MetaStore::open(domain.disk(), CHILD).map_err(|e| e.to_string())?;
        let snap = store.snapshot().map_err(|e| e.to_string())?;
        matches(&snap, &states[plan.len()], &universe).map_err(|why| format!("final: {why}"))?;
        Ok(format!("ok state={expected}"))
    }

    /// Commit A and B of `two_plan`, with a copy of the file after A, and the process blocked at the return of B.
    pub fn two_plan() -> Vec<Vec<Write>> {
        plan(900, 2, 40)
    }

    #[cfg(target_os = "linux")]
    fn two_commits_run(root: &str) -> Result<(), String> {
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let domain = Domain::open(disk, "w").map_err(|e| e.to_string())?;
        let hook = HookCrash::at_occurrence("meta_committed", 2, std::io::stdout());
        let mut store =
            MetaStore::open_with_crash(domain.disk(), CHILD, hook).map_err(|e| e.to_string())?;
        let plan = two_plan();
        commit_writes(&mut store, &plan[0]).map_err(|e| e.to_string())?;
        let base = Path::new(root);
        std::fs::copy(base.join("w/meta/meta.redb"), base.join("previous.redb"))
            .map_err(|e| e.to_string())?;
        commit_writes(&mut store, &plan[1]).map_err(|e| e.to_string())?;
        Err("the plan ended before the second commit returned".to_owned())
    }

    /// Opens the store in this process: `ok` when it holds exactly commit B, `corrupt` when it refuses as damaged.
    #[cfg(target_os = "linux")]
    pub fn open_after_damage(root: &str) -> Result<&'static str, String> {
        let plan = two_plan();
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let domain = Domain::open(disk, "w").map_err(|e| e.to_string())?;
        match MetaStore::open(domain.disk(), CHILD) {
            Err(sp_storage::meta::MetaError::Corrupt(_)) => Ok("corrupt"),
            Err(e) => Err(format!("refused with something else: {e}")),
            Ok(store) => {
                let snap = store.snapshot().map_err(|e| e.to_string())?;
                let state = states(&plan).pop().ok_or("no state")?;
                matches(&snap, &state, &universe(&plan))?;
                Ok("ok")
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["meta", root, point, occurrence, variant] => {
                let occurrence = occurrence.parse().expect("occurrence");
                let variant = variant.parse().expect("variant");
                panic!(
                    "{}",
                    blocked_run(root, point, occurrence, variant).expect_err("never returns Ok")
                );
            }
            ["meta-two", root] => {
                panic!("{}", two_commits_run(root).expect_err("never returns Ok"));
            }
            ["meta-check", root, variant, expected] => {
                let variant = variant.parse().expect("variant");
                let expected = expected.parse().expect("expected");
                report_result(
                    &check(root, variant, expected).unwrap_or_else(|e| format!("error: {e}")),
                );
            }
            _ => panic!("unknown crash-child scenario {scenario:?}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "the process-kill children run on Linux only"
        );
    }
}

fn scratch_for(point: &str, rep: usize) -> std::path::PathBuf {
    meta_support::scratch(&format!("{point}-{rep}"))
}

/// Kills the child at `point` (its `occurrence`-th hit), then runs the check in a fresh process against `expected`.
fn kill_and_check(
    harness: &KillHarness,
    point: &str,
    occurrence: usize,
    variant: u64,
    expected: usize,
    rep: usize,
) {
    let root = scratch_for(point, rep);
    let root_str = root.to_str().expect("a UTF-8 scratch path");
    let child = [
        "meta",
        root_str,
        point,
        &occurrence.to_string(),
        &variant.to_string(),
    ]
    .join("|");
    harness
        .kill_at(&child, point)
        .unwrap_or_else(|e| panic!("{point} #{occurrence} variant {variant}: {e}"));
    let state = harness
        .run(
            &[
                "meta-check",
                root_str,
                &variant.to_string(),
                &expected.to_string(),
            ]
            .join("|"),
        )
        .unwrap_or_else(|e| panic!("{point} #{occurrence}: the fresh process failed: {e}"));
    assert!(
        state.starts_with("ok "),
        "{point} #{occurrence} variant {variant}: {state}"
    );
    let _ = fs::remove_dir_all(&root);
}

// obligation: D7.1-6 kind=process-kill suite=meta-kill
#[test]
fn a_process_killed_at_the_metadata_commit_point_reopens_all_new_or_all_old() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let _serial = serial();
    let harness = KillHarness::reexec("meta_crash_child_entry").expect("the test binary path");
    // Killed right after `redb` returned from a commit (`meta_committed`): that commit is on the medium.
    for rep in 0..60usize {
        let occurrence = 1 + rep % 6;
        kill_and_check(
            &harness,
            "meta_committed",
            occurrence,
            (rep % 3) as u64,
            occurrence,
            rep,
        );
    }
    // Killed with the closure run and nothing committed (`meta_staged`): the commit is not there.
    for rep in 0..30usize {
        let occurrence = 1 + rep % 6;
        kill_and_check(
            &harness,
            "meta_staged",
            occurrence,
            (rep % 3) as u64,
            occurrence - 1,
            rep,
        );
    }
    // Killed once the database is created, synced and its entry synced: an empty store, usable.
    for rep in 0..6usize {
        kill_and_check(&harness, "meta_created", 1, (rep % 3) as u64, 0, rep);
    }
}

/// The crash child: the test binary re-executes itself and runs only this test, with the scenario in the environment.
/// In a normal run it does nothing and is ignored.
#[test]
#[ignore = "the crash child of the process-kill test, run by KillHarness"]
fn meta_crash_child_entry() {
    kill::run_from_env();
}

// ---------------------------------------------------------------------------------------------------------------
// No payloads, index bodies or deletable strings

/// A type that can carry a payload, an index body or a string: variable length.
fn carries_variable_data(text: &str) -> Option<&'static str> {
    const VARIABLE: [&str; 6] = ["Vec", "String", "str", "Box", "Cow", "Bytes"];
    if text.contains("[u8]") {
        return Some("[u8]");
    }
    let w = words(text);
    VARIABLE.into_iter().find(|v| w.contains(v))
}

// obligation: O89-1
#[test]
fn the_metadata_tables_hold_only_fixed_width_ids_hashes_and_integers() {
    // By construction: no public function or public field of the tables and the store takes or returns a variable
    // length value. Two functions are known: the opener names its child directory, and `table_names` lists the
    // schema (the table names, never data).
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0usize;
    for file in ["src/meta/tables.rs", "src/meta/store.rs"] {
        let source = fs::read_to_string(root.join(file)).expect("read the source");
        for (name, signature) in public_signatures(&source) {
            if matches!(name.as_str(), "open" | "open_with_crash" | "table_names") {
                continue;
            }
            checked += 1;
            if let Some(what) = carries_variable_data(&signature) {
                panic!("{file}: `pub fn {name}` takes or returns {what}: {signature}");
            }
        }
        for line in source.lines() {
            let line = line.trim_start();
            let Some(field) = line.strip_prefix("pub ") else {
                continue;
            };
            // `pub fn`, `pub struct`, `pub enum`, `pub const`, `pub use` and `pub(crate)` items are not fields. A
            // `&'static str` field (the message of `Corrupt`, the name of a table in `TableShape`) is a literal of
            // the source: it cannot hold data a caller supplied.
            if field.starts_with(['f', 's', 'e', 'c', 'u', '(', 't', 'm']) && !field.contains(": ")
            {
                continue;
            }
            if field.contains("&'static str") {
                continue;
            }
            if field.contains(": ") && !field.starts_with("fn ") && !field.starts_with("const ") {
                checked += 1;
                if let Some(what) = carries_variable_data(field) {
                    panic!("{file}: the field `{line}` is {what}");
                }
            }
        }
    }
    assert!(checked > 40, "the scan looked at {checked} items only");

    // By measurement: the database holds exactly the six tables, and every entry is its fixed width.
    let (dom, _ctl) = domain_on(sim_disk(4096, 3));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    let plan = plan(9, 4, 300);
    for writes in &plan {
        commit_writes(&mut store, writes).expect("commit");
    }
    // the outcomes of a window of entries, one of every kind, in one more commit
    let mut rng = Seed(11).rng();
    let w = who(&mut rng);
    store
        .commit(|tx| {
            for (at, kind) in [
                OutcomeKind::Admitted,
                OutcomeKind::Replayed,
                OutcomeKind::Conflict,
                OutcomeKind::InvalidRoute,
                OutcomeKind::InvalidBatch,
            ]
            .into_iter()
            .enumerate()
            {
                let index = 1 + at as u64;
                let held = kind
                    .answers_with_receipt()
                    .then(|| receipt(&mut rng, &w, index));
                let mut outcome = Outcome::new(kind, 1, 64 * index, 1, held)?;
                if kind == OutcomeKind::Admitted {
                    outcome.mark_row(0);
                    outcome.mark_row(511);
                }
                tx.put_outcome(&w.group, index, &outcome)?;
            }
            tx.put_org_epoch(
                &w.group,
                &OrgEpoch {
                    epoch: 3,
                    fence_index: 1,
                },
            )?;
            Ok(())
        })
        .expect("commit the outcomes");
    let snap = store.snapshot().expect("snapshot");
    assert_eq!(
        snap.table_names().expect("names"),
        [
            "applied",
            "deny",
            "org_epochs",
            "outcomes",
            "receipts",
            "tombstones"
        ],
        "the database holds a table that is not one of the six"
    );
    let widths = [
        APPLIED_KEY_LEN + APPLIED_LEN,
        RECEIPT_KEY_LEN + RECEIPT_LEN,
        TOMBSTONE_KEY_LEN + TOMBSTONE_LEN,
        DENY_KEY_LEN + DENY_LEN,
        OUTCOME_KEY_LEN + OUTCOME_LEN,
        ORG_EPOCH_KEY_LEN + ORG_EPOCH_LEN,
    ];
    assert_eq!(
        widths,
        [40, 234, 81, 48, 267, 32],
        "an entry width changed: update docs/storage/format-v1.md"
    );
    for (shape, width) in snap.shapes().expect("shapes").iter().zip(widths) {
        assert!(shape.entries > 0, "{shape:?} is empty");
        assert_eq!(
            shape.stored_bytes,
            shape.entries * width as u64,
            "{}: the bytes stored are not entries x fixed width: {shape:?}",
            shape.name
        );
    }
    // And no key or value outgrew its width: the receipts of the plan are all there.
    let universe = universe(&plan);
    matches(&snap, &states(&plan)[plan.len()], &universe).expect("the store holds the model");
}

// obligation: I-meta-9
#[test]
fn on_a_real_file_system_damage_to_the_latest_synced_commit_is_refused() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let _serial = serial();
    let harness = KillHarness::reexec("meta_crash_child_entry").expect("the test binary path");
    for mode in ["none", "slot", "tree"] {
        let root = scratch_for(&format!("damage-{mode}"), 0);
        let root_str = root.to_str().expect("a UTF-8 scratch path");
        // The child commits A, copies the file, commits B and is killed as B returns: B is synced, the shutdown
        // never ran, so the file holds a previous valid slot and no rewrite.
        harness
            .kill_at(&["meta-two", root_str].join("|"), "meta_committed")
            .unwrap_or_else(|e| panic!("{mode}: {e}"));
        let db = root.join("w/meta/meta.redb");
        let previous = fs::read(root.join("previous.redb")).expect("the copy after A");
        let mut image = fs::read(&db).expect("the database");
        match mode {
            "slot" => meta_support::flip_primary_slot_checksum(&mut image),
            "tree" => assert!(
                meta_support::damage_pages_only_in_the_latest(&mut image, &previous) > 0,
                "commit B wrote no page of its own"
            ),
            _ => {}
        }
        fs::write(&db, &image).expect("damage the file");
        #[cfg(target_os = "linux")]
        {
            let answer =
                kill::open_after_damage(root_str).unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert_eq!(
                answer,
                if mode == "none" { "ok" } else { "corrupt" },
                "{mode}: damage to the latest synced commit"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }
}
