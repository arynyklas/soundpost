//! Erasure by file generations under the simulator (Task 1.8): a crash at every disk operation of an erasure converges
//! on rerun and never serves an old generation, the hard state is carried into the new WAL, the metadata database is
//! rebuilt from the snapshot of the live generation plus the certified WAL suffix, a selector flip after an erasure is
//! repaired through the open, and a cut that seals only part of what is applied reopens with receipts on both sides.
//!
//! Crash evidence is named honestly: these tests power-cycle a `SimDisk` at every operation boundary of the erasure (the
//! process dies at the n-th disk operation; unsynced data is lost, kept or kept per sector).

#![allow(clippy::type_complexity)]

mod erase_support;
mod group_support;
mod read_support;

use std::path::Path;
use std::sync::Arc;

use erase_support::*;
use group_support::*;
use read_support::project_id;
use sp_auth::PolicyEpoch;
use sp_auth::testing::issue_erase;
use sp_durablefs::{CrashPoints, Domain, GenerationRoot, Publication};
use sp_model::{Code, Fault, Id, NormalizedBatch, Outcome, Receipt, RouteSlot, Signal};
use sp_sim::{CrashPolicy, Disk, Seed, SimDisk, Suite, World, WorldConfig, sim};
use sp_storage::deny::{DeletePredicate, DenyEpoch, fence_payload};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_guard::NoGuard;
use sp_storage::group::OpMeta;
use sp_storage::meta::ReceiptKey;
use sp_storage::segment;
use sp_storage::sim_suite::{ProbeState, SharedDisk, SimEvent, SimGroup, SimGroupConfig};
use sp_storage::store::{OpenReport, SharedCrash};
use sp_storage::wal::HardState;

const SLOT: u16 = 30;
const DIR: &str = "w/g30";

/// The data of the group: the organization of `t` holds the project of `t` (it stays) and `dead` (it is erased).
struct Env {
    disk: SharedDisk<SimDisk>,
    t: Tenant,
    dead: Tenant,
    s: RouteSlot,
    deny: Arc<DenyEpoch>,
}

impl Env {
    fn new(seed: u64) -> Env {
        let (disk, _) = sim_disk(seed);
        let t = Tenant::new();
        Env {
            disk,
            dead: project_tenant(&t, project_id(7)),
            t,
            s: slot(SLOT),
            deny: Arc::new(DenyEpoch::new()),
        }
    }

    fn open(&self, world: &World<SimEvent>, state: &Arc<ProbeState>) -> Result<SimGroup, Fault> {
        self.open_with_crash(world, state, SharedCrash::none())
    }

    fn open_with_crash(
        &self,
        world: &World<SimEvent>,
        state: &Arc<ProbeState>,
        crash: SharedCrash,
    ) -> Result<SimGroup, Fault> {
        SimGroup::open_with_crash(
            probe(&self.disk, state),
            DIR,
            &SimGroupConfig {
                slot: self.s,
                incarnation: world.incarnation(),
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                acknowledge: false,
            },
            self.deny.clone(),
            Arc::new(world.clock().clone()),
            crash,
        )
    }

    fn op_meta(&self, who: &Tenant) -> OpMeta {
        OpMeta {
            scope: who.scope(),
            org: who.org,
            project: who.project,
            source: who.source,
        }
    }

    fn batch_of(&self, who: &Tenant, no: u64, marker: &[u8], time_ns: i64) -> NormalizedBatch {
        batch(
            who,
            self.s,
            no,
            no,
            vec![marked(who, self.s, marker, no as usize, time_ns)],
        )
    }

    /// Proposes batch `no` of `who` (a log record with `marker` at `time_ns`) and lets the group finish: its reply.
    fn write(
        &self,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
        who: &Tenant,
        no: u64,
        marker: &[u8],
        time_ns: i64,
    ) -> Option<Outcome<Receipt>> {
        self.propose(
            world,
            group,
            who,
            no,
            &self.batch_of(who, no, marker, time_ns),
        );
        group.run(world);
        group
            .take_replies()
            .into_iter()
            .find(|(token, _)| *token == no)
            .map(|(_, outcome)| outcome)
    }

    fn propose(
        &self,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
        who: &Tenant,
        token: u64,
        batch: &NormalizedBatch,
    ) {
        let payload = sp_storage::entry::encode_batch(batch);
        group.propose(world, token, self.op_meta(who), payload);
    }

    /// Denies `predicates` of the organization through a fence entry of the group's log.
    fn deny(
        &self,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
        token: u64,
        predicates: &[DeletePredicate],
    ) {
        let cap = issue_erase(self.t.org, self.t.source, PolicyEpoch::new(1));
        let operation = Id::from_bytes([token as u8; 16]).expect("a nonzero id");
        let payload = fence_payload(&cap, operation, predicates).expect("a fence");
        group.propose_fence(world, token, payload);
        group.run(world);
        let replies = group.take_replies();
        assert!(
            matches!(replies.as_slice(), [(t, Outcome::Applied(_))] if *t == token),
            "the fence was answered {replies:?}"
        );
    }

    fn predicate(&self) -> ErasePredicate {
        ErasePredicate {
            org: self.t.org,
            deny: Some(self.deny.snapshot()),
            expired_through_ns: None,
        }
    }

    fn key(&self, who: &Tenant, no: u64) -> ReceiptKey {
        ReceiptKey::new(
            who.org,
            who.project,
            who.source,
            who.producer,
            self.s.get() as u8,
            batch_id(no),
        )
        .expect("a slot below 64")
    }

    /// The data of every test: the dead project's batches 1 and 2, a cut (so the canary is in a segment page and in the
    /// WAL), batch 3 in the window, the staying project's batch 4, a rejected change of batch 2, and the fence that
    /// denies the dead project. Returns the receipts acknowledged, by batch number.
    fn seed(
        &self,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
    ) -> Result<Vec<(u64, Receipt)>, String> {
        let mut acked = Vec::new();
        let mut note = |no: u64, outcome: Option<Outcome<Receipt>>| match outcome {
            Some(Outcome::Applied(receipt)) => {
                acked.push((no, receipt));
                Ok(())
            }
            other => Err(format!("batch {no} was answered {other:?}")),
        };
        let dead = self.dead;
        note(1, self.write(world, group, &dead, 1, DEAD, 10))?;
        note(2, self.write(world, group, &dead, 2, DEAD, 20))?;
        group
            .cut_now(world)
            .map_err(|e| format!("the cut: {e}"))?
            .ok_or("nothing was sealed")?;
        note(3, self.write(world, group, &dead, 3, DEAD, 30))?;
        let keep = self.t;
        note(4, self.write(world, group, &keep, 4, KEEP, 40))?;
        // a payload that is only ever rejected: batch 2 again, with other content
        let changed = batch(&dead, self.s, 2, 99, vec![marked(&dead, self.s, REJ, 0, 5)]);
        self.propose(world, group, &dead, 50, &changed);
        group.run(world);
        let rejected = group.take_replies();
        if !matches!(rejected.as_slice(), [(50, Outcome::AppliedRejected(f))] if f.code() == Code::Conflict)
        {
            return Err(format!("the changed batch was answered {rejected:?}"));
        }
        self.deny(
            world,
            group,
            60,
            &[DeletePredicate::Project {
                project: dead.project,
            }],
        );
        Ok(acked)
    }

    /// What a group serves after an open or an erasure: the staying project's row reads back, the dead project is
    /// denied, every acknowledged receipt is the one it was acknowledged as.
    fn check_serving(&self, group: &mut SimGroup, acked: &[(u64, Receipt)]) -> Result<(), String> {
        let rows = group
            .handle(self.t.scope())
            .records(
                self.t.project,
                Signal::Log,
                &marked(&self.t, self.s, KEEP, 4, 40).owner_key,
            )
            .map_err(|e| format!("the staying project's rows: {e}"))?;
        if rows.len() != 1 {
            return Err(format!(
                "the staying project reads back {} rows",
                rows.len()
            ));
        }
        match group.handle(self.dead.scope()).records(
            self.dead.project,
            Signal::Log,
            &marked(&self.dead, self.s, DEAD, 1, 10).owner_key,
        ) {
            Err(fault) if fault.code() == Code::Forbidden => {}
            other => {
                return Err(format!(
                    "the retired project is not denied: {:?}",
                    other.map(|r| r.len())
                ));
            }
        }
        for (no, receipt) in acked {
            let who = if *no == 4 { &self.t } else { &self.dead };
            let stored = group
                .lookup(&self.key(who, *no))
                .map_err(|e| format!("the receipt of batch {no}: {e}"))?
                .ok_or_else(|| format!("the receipt of batch {no} is gone"))?;
            if stored.cursor != receipt.cursor || stored.hash != *receipt.hash.as_bytes() {
                return Err(format!("the receipt of batch {no} changed: {stored:?}"));
            }
        }
        Ok(())
    }

    /// The raw bytes of every file of the group's domain whose path the live generation needs.
    fn live_files(&self, group: &mut SimGroup) -> Result<Vec<(String, Vec<u8>)>, String> {
        let live: Vec<String> = group
            .residual()
            .map_err(|e| format!("the inventory: {e}"))?
            .into_iter()
            .filter(|file| file.live)
            .map(|file| file.path)
            .collect();
        Ok(sim_files(&self.disk, DIR)
            .into_iter()
            .filter(|(path, _)| live.iter().any(|l| path.ends_with(l.as_str())))
            .collect())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// A crash at every operation of an erasure

fn run_case(seed: u64, stop: Option<u64>, policy: CrashPolicy) -> Result<u64, String> {
    let env = Env::new(seed);
    let mut world: World<SimEvent> = World::new(Seed(seed), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env.open(&world, &state).map_err(|e| format!("open: {e}"))?;
    let acked = env.seed(&mut world, &mut group)?;
    state.reset();
    if let Some(n) = stop {
        state.stop_at(n);
    }
    let erased = group.erase(&mut world, &env.predicate(), &NoGuard);
    let used = state.ops();
    if stop.is_none() {
        erased.map_err(|e| format!("a clean erasure failed: {e}"))?;
    }
    drop(group);

    // the power cycle and the restart
    env.disk.with(|d| d.crash(policy));
    world.crash(policy);
    let mut group = env
        .open(&world, &ProbeState::new())
        .map_err(|e| format!("reopen after {stop:?}: {e}"))?;
    let report = group.report().clone();
    let era = group.view().era;
    if era != report.file_generation || !(1..=2).contains(&era) {
        return Err(format!(
            "stop {stop:?}: the view is of era {era}, the open served {report:?}"
        ));
    }
    // never an old generation once the root named the new one, never a half-made one: what is live is whole
    env.check_serving(&mut group, &acked)
        .map_err(|e| format!("stop {stop:?}, era {era}: {e}"))?;
    if era == 2 {
        let live = env.live_files(&mut group)?;
        let found = scan(&live, DEAD);
        if !found.nowhere() {
            return Err(format!(
                "stop {stop:?}: the new generation serves erased bytes: {found:?}"
            ));
        }
        if report.base_index == 0 || report.certified != report.base_index {
            return Err(format!(
                "stop {stop:?}: the new WAL is not empty: {report:?}"
            ));
        }
    }

    // rerun: converges, whatever the crash left
    let again = group
        .erase(&mut world, &env.predicate(), &NoGuard)
        .map_err(|e| format!("stop {stop:?}: the rerun: {e}"))?;
    if !again.complete {
        return Err(format!(
            "stop {stop:?}: the rerun left files held: {again:?}"
        ));
    }
    let files = sim_files(&env.disk, DIR);
    for (name, needle) in [("erased", DEAD), ("rejected", REJ)] {
        let found = scan(&files, needle);
        if !found.nowhere() {
            return Err(format!(
                "stop {stop:?}: {name} bytes survived the rerun: {found:?}"
            ));
        }
    }
    let kept = scan(&files, KEEP);
    if kept.segment_rows == 0 || kept.wal_records != 0 {
        return Err(format!(
            "stop {stop:?}: the staying row is not in a segment: {kept:?}"
        ));
    }
    if !group
        .residual()
        .map_err(|e| e.to_string())?
        .iter()
        .all(|f| f.live)
    {
        return Err(format!(
            "stop {stop:?}: superseded files remain after the rerun"
        ));
    }
    env.check_serving(&mut group, &acked)
        .map_err(|e| format!("stop {stop:?}, after the rerun: {e}"))?;
    let era_after = group.view().era;
    if era_after != era + 1 {
        return Err(format!("stop {stop:?}: era {era} became {era_after}"));
    }
    drop(group);
    // and the converged state survives another restart
    let mut group = env
        .open(&world, &ProbeState::new())
        .map_err(|e| format!("second reopen after {stop:?}: {e}"))?;
    if group.view().era != era_after {
        return Err(format!(
            "stop {stop:?}: the second open serves era {}",
            group.view().era
        ));
    }
    env.check_serving(&mut group, &acked)
        .map_err(|e| format!("stop {stop:?}, second reopen: {e}"))?;
    Ok(used)
}

fn crash_sweep(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    let mut rng = world.seed().fork("erase").rng();
    use sp_sim::Rng;
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    // the whole erasure, to its end: its operations
    let total = run_case(seed, None, policy)?;
    // every operation boundary of a small erasure, a seeded sample of them otherwise (the first and the last included)
    let points: Vec<u64> = if total <= 120 {
        (1..=total).collect()
    } else {
        let mut v = vec![1, total];
        for _ in 0..100 {
            v.push(1 + rng.below(total));
        }
        v.sort_unstable();
        v.dedup();
        v
    };
    for n in points {
        run_case(seed, Some(n), policy)?;
    }
    Ok(())
}

// obligation: O110-2 kind=sim suite=erase-crash-sim
#[test]
fn a_crash_at_every_erase_step_converges_on_rerun_and_never_serves_an_old_generation() {
    let suite = Suite::new("erase-crash-sim", crash_sweep);
    sim::evidence(&suite, 0..4);
}

// ---------------------------------------------------------------------------------------------------------------
// The hard state and the frontier are carried

// obligation: O110-3, D7.1-11
#[test]
fn erase_after_a_terminal_hard_state_and_no_further_proposals_keeps_the_hard_state() {
    let env = Env::new(301);
    let mut world: World<SimEvent> = World::new(Seed(301), WorldConfig::default());
    let mut group = env.open(&world, &ProbeState::new()).expect("open");
    let acked = env.seed(&mut world, &mut group).expect("the data");
    // the last thing the log holds is a hard state frame (a term, a vote), with no entry after it
    let hard = HardState {
        term: 3,
        vote: 9,
        commit: 6,
    };
    group.propose_hard_state(&mut world, hard);
    group.run(&mut world);
    assert_eq!(group.hard_state(), hard, "the WAL certified the hard state");

    let report = group
        .erase(&mut world, &env.predicate(), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    let cut = report.slots[0].cut;
    assert_eq!(
        cut, 6,
        "five batches and the fence are the entries below the cut"
    );
    assert_eq!(
        group.hard_state(),
        hard,
        "the new WAL starts from the old hard state"
    );
    drop(group);

    // no further proposals: the open finds the hard state the new frontier was seeded with, and nothing above the cut
    let mut group = env.open(&world, &ProbeState::new()).expect("reopen");
    let opened = group.report().clone();
    assert_eq!(opened.hard_state, hard);
    assert_eq!(opened.base_index, cut);
    assert_eq!(opened.certified, cut);
    assert_eq!(opened.file_generation, 2);
    assert_eq!(opened.sealed_cut, cut);
    assert_eq!(opened.replayed_committed + opened.replayed_verified, 0);
    env.check_serving(&mut group, &acked)
        .expect("the data serves");
    // and the next entry is the first of the new log
    let outcome = env.write(&mut world, &mut group, &env.t, 70, KEEP, 70);
    let Some(Outcome::Applied(receipt)) = outcome else {
        panic!("a new write after the erasure was answered {outcome:?}");
    };
    assert_eq!(receipt.cursor.index, cut + 1);
}

// ---------------------------------------------------------------------------------------------------------------
// The metadata database is derived state

fn meta_path() -> &'static Path {
    Path::new("w/g30/meta-2/meta.redb")
}

fn damage_meta(env: &Env) {
    env.disk.with(|d| {
        let file = d.open(meta_path()).expect("the metadata database");
        d.write_all_at(file, 0, &[0xFF; 16]).expect("damage");
        d.sync_data(file).expect("sync");
    });
}

// obligation: I-meta-16 kind=production
#[test]
fn a_damaged_metadata_file_is_rebuilt_from_the_snapshot_and_the_wal_suffix() {
    let env = Env::new(302);
    let mut world: World<SimEvent> = World::new(Seed(302), WorldConfig::default());
    let mut group = env.open(&world, &ProbeState::new()).expect("open");
    let mut acked = env.seed(&mut world, &mut group).expect("the data");
    group
        .erase(&mut world, &env.predicate(), &NoGuard)
        .expect("erased");
    // two commands above the cut: the suffix the rebuild replays on top of the snapshot
    for no in [5u64, 6] {
        let outcome = env.write(&mut world, &mut group, &env.t, no, KEEP, 50 + no as i64);
        let Some(Outcome::Applied(receipt)) = outcome else {
            panic!("batch {no}: {outcome:?}");
        };
        acked.push((no, receipt));
    }
    drop(group);
    damage_meta(&env);

    let mut group = env.open(&world, &ProbeState::new()).expect("reopen");
    let report = group.report().clone();
    assert!(report.meta_rebuilt, "{report:?}");
    assert!(
        report.meta_from_snapshot,
        "the WAL no longer starts at index 0: the snapshot is the source: {report:?}"
    );
    assert_eq!(report.file_generation, 2);
    assert_eq!(
        report.replayed_committed, 2,
        "the suffix above the cut is replayed: {report:?}"
    );
    // receipts of both sides of the cut (the snapshot's and the suffix's), the deny fence and the rows
    for (no, receipt) in &acked {
        let who = if *no == 1 || *no == 2 || *no == 3 {
            &env.dead
        } else {
            &env.t
        };
        let stored = group
            .lookup(&env.key(who, *no))
            .expect("a lookup")
            .unwrap_or_else(|| panic!("the receipt of batch {no} is gone"));
        assert_eq!(stored.cursor, receipt.cursor, "batch {no}");
    }
    match group.handle(env.dead.scope()).records(
        env.dead.project,
        Signal::Log,
        &marked(&env.dead, env.s, DEAD, 1, 10).owner_key,
    ) {
        Err(fault) if fault.code() == Code::Forbidden => {}
        other => panic!(
            "the deny fence was not restored: {:?}",
            other.map(|r| r.len())
        ),
    }
}

// obligation: I-meta-16 kind=production
#[test]
fn an_open_with_a_damaged_metadata_file_and_no_snapshot_refuses_and_deletes_nothing() {
    let env = Env::new(303);
    let mut world: World<SimEvent> = World::new(Seed(303), WorldConfig::default());
    let mut group = env.open(&world, &ProbeState::new()).expect("open");
    env.seed(&mut world, &mut group).expect("the data");
    group
        .erase(&mut world, &env.predicate(), &NoGuard)
        .expect("erased");
    drop(group);
    // the generation that publishes the same files without their snapshot (a root another build or a bug could write)
    {
        let domain = Domain::open(probe(&env.disk, &ProbeState::new()), DIR).expect("the domain");
        let mut root = GenerationRoot::open(domain.disk(), DIR).expect("the root");
        let opened = root.current().expect("current").expect("a generation");
        let snapshot = opened
            .generation
            .sealed
            .iter()
            .find(|file| file.path.ends_with("/snapshot.spsn"))
            .expect("the snapshot of the erasure generation")
            .path
            .clone();
        let next = root.next_generation().expect("a number");
        root.commit(
            next,
            Some(opened.generation.generation),
            &Publication {
                cut: opened.generation.cut,
                deny_generation: opened.generation.deny_generation,
                mutable: opened.generation.mutable.clone(),
                remove: vec![snapshot],
            },
        )
        .expect("the commit");
    }
    damage_meta(&env);
    let before = env.disk.with(|d| {
        let file = d.open(meta_path()).expect("the metadata database");
        let mut bytes = vec![0u8; d.len(file).expect("a length") as usize];
        d.read_exact_at(file, 0, &mut bytes).expect("a read");
        bytes
    });
    match env.open(&world, &ProbeState::new()) {
        Err(fault) => assert_eq!(fault.code(), Code::Corrupt),
        Ok(_) => panic!("an open served a store whose metadata it could not rebuild"),
    }
    let after = env.disk.with(|d| {
        let file = d
            .open(meta_path())
            .expect("the metadata database is still there");
        let mut bytes = vec![0u8; d.len(file).expect("a length") as usize];
        d.read_exact_at(file, 0, &mut bytes).expect("a read");
        bytes
    });
    assert_eq!(
        before, after,
        "the refusing open changed the damaged database"
    );
}

/// Flips the commit-slot selector (bit 0 of the "god byte", offset 9) of the metadata database of the new generation.
fn flip_selector(env: &Env) {
    env.disk.with(|d| {
        let file = d.open(meta_path()).expect("the metadata database");
        let mut byte = [0u8; 1];
        d.read_exact_at(file, 9, &mut byte).expect("the god byte");
        d.write_all_at(file, 9, &[byte[0] ^ 1]).expect("flip");
        d.sync_data(file).expect("sync");
    });
}

/// One selector flip after an erasure and `writes` commits above it: the receipts, the applied cursor and the rows
/// after the open are the ones before the crash, whatever `redb` made of the flipped selector. Returns the open's report.
fn flip_case(seed: u64, writes: u64) -> OpenReport {
    let env = Env::new(seed);
    let mut world: World<SimEvent> = World::new(Seed(seed), WorldConfig::default());
    let mut group = env.open(&world, &ProbeState::new()).expect("open");
    let mut acked = env.seed(&mut world, &mut group).expect("the data");
    group
        .erase(&mut world, &env.predicate(), &NoGuard)
        .expect("erased");
    let seeded = acked.len();
    for no in 5..5 + writes {
        let outcome = env.write(&mut world, &mut group, &env.t, no, KEEP, 50 + no as i64);
        let Some(Outcome::Applied(receipt)) = outcome else {
            panic!("writes {writes}, batch {no}: {outcome:?}");
        };
        acked.push((no, receipt));
    }
    let published = group.published();
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    flip_selector(&env);
    let mut group = env
        .open(&world, &ProbeState::new())
        .unwrap_or_else(|e| panic!("writes {writes}: the open after the flip refused: {e}"));
    let report = group.report().clone();
    assert_eq!(report.base_index, 6, "writes {writes}: {report:?}");
    assert_eq!(report.certified, 6 + writes, "writes {writes}: {report:?}");
    if report.meta_rebuilt {
        // redb refused (or served a database older than the WAL's base): only the snapshot plus the suffix rebuild it
        assert!(
            report.meta_from_snapshot,
            "writes {writes}: the rebuild must come from the snapshot of the generation: {report:?}"
        );
        assert_eq!(
            report.replayed_committed, writes,
            "writes {writes}: the whole suffix is replayed above the snapshot's cut: {report:?}"
        );
    } else {
        // redb served a commit it could verify (the newest, or an older one): the certified suffix beyond it is replayed
        assert!(report.meta_applied >= 6, "writes {writes}: {report:?}");
        assert_eq!(
            report.meta_applied + report.replayed_committed,
            report.certified,
            "writes {writes}: nothing of the certified suffix may be skipped: {report:?}"
        );
    }
    assert_eq!(
        group.published(),
        published,
        "writes {writes}: the applied cursor moved: {report:?}"
    );
    for (no, receipt) in &acked {
        let who = if (1..=3).contains(no) {
            &env.dead
        } else {
            &env.t
        };
        let stored = group
            .lookup(&env.key(who, *no))
            .expect("a lookup")
            .unwrap_or_else(|| panic!("writes {writes}: the receipt of batch {no} is gone"));
        assert_eq!(stored.cursor, receipt.cursor, "writes {writes}: batch {no}");
        assert_eq!(
            stored.hash,
            *receipt.hash.as_bytes(),
            "writes {writes}: batch {no}"
        );
    }
    env.check_serving(&mut group, &acked[..seeded])
        .unwrap_or_else(|e| panic!("writes {writes}: {e}"));
    report
}

// obligation: I-meta-16 kind=production
#[test]
fn a_flipped_selector_after_an_erasure_is_repaired_through_the_open() {
    // What `redb` does with a flipped selector depends on whether the older commit's pages survived the commits above
    // it (observed on the simulator, vendored redb 5): it serves the newest commit again, or it refuses and shrinks the
    // file, and the open rebuilds from the snapshot. The obligation (R-22, I-meta-16) is the same on every path:
    // identical receipts and cursors, whatever redb does; that is all this test asserts, so it does not depend on
    // redb's layout or repair. The rebuild branch is forced, independent of the selector, by
    // `a_damaged_metadata_file_is_rebuilt_from_the_snapshot_and_the_wal_suffix`.
    for writes in 0..=6u64 {
        let _ = flip_case(400 + writes, writes);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// A cut that seals only part of what is applied (carried from Task 1.6b)

fn partial_cut_case(seed: u64, stop: Option<u64>, policy: CrashPolicy) -> Result<u64, String> {
    let env = Env::new(seed);
    let mut world: World<SimEvent> = World::new(Seed(seed), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env.open(&world, &state).map_err(|e| format!("open: {e}"))?;
    state.reset();
    if let Some(n) = stop {
        state.stop_at(n);
    }
    let mut acked: Vec<(u64, Receipt)> = Vec::new();
    let t = env.t;
    // three commands applied and published
    for no in 1..=3u64 {
        env.propose(
            &mut world,
            &mut group,
            &t,
            no,
            &env.batch_of(&t, no, KEEP, no as i64),
        );
    }
    while group.published() < 3 && !state.is_dead() {
        if !group.pump(&mut world) {
            break;
        }
    }
    // the cut is asked for at 3; two commands are proposed behind it before the executor runs it: the cut seals
    // the first three and leaves the other two in the window
    if !state.is_dead() {
        group.request_cut(&mut world);
        for no in 4..=5u64 {
            env.propose(
                &mut world,
                &mut group,
                &t,
                no,
                &env.batch_of(&t, no, KEEP, no as i64),
            );
        }
    }
    while !state.is_dead() && group.pump(&mut world) {}
    for (token, outcome) in group.take_replies() {
        if let Outcome::Applied(receipt) = outcome {
            acked.push((token, receipt));
        }
    }
    let used = state.ops();
    drop(group);

    env.disk.with(|d| d.crash(policy));
    world.crash(policy);
    let mut group = env
        .open(&world, &ProbeState::new())
        .map_err(|e| format!("reopen after {stop:?}: {e}"))?;
    // every acknowledged command, on either side of the cut, reads back with the receipt it was acknowledged as
    for (no, receipt) in &acked {
        let stored = group
            .lookup(&env.key(&t, *no))
            .map_err(|e| format!("stop {stop:?}: the receipt of batch {no}: {e}"))?
            .ok_or_else(|| format!("stop {stop:?}: the receipt of batch {no} is gone"))?;
        if stored.cursor != receipt.cursor {
            return Err(format!(
                "stop {stop:?}: batch {no} moved to {:?}",
                stored.cursor
            ));
        }
        let rows = group
            .handle(t.scope())
            .records(
                t.project,
                Signal::Log,
                &marked(&t, env.s, KEEP, *no as usize, *no as i64).owner_key,
            )
            .map_err(|e| format!("stop {stop:?}: the rows of batch {no}: {e}"))?;
        if rows.len() != 1 {
            return Err(format!(
                "stop {stop:?}: batch {no} reads back {} rows",
                rows.len()
            ));
        }
    }
    Ok(used)
}

fn partial_cut_sweep(world: &mut World<SimEvent>) -> Result<(), String> {
    use sp_sim::Rng;
    let seed = world.seed().0;
    let mut rng = world.seed().fork("partial-cut").rng();
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    let total = partial_cut_case(seed, None, policy)?;
    let points: Vec<u64> = if total <= 160 {
        (1..=total).collect()
    } else {
        let mut v = vec![1, total];
        for _ in 0..80 {
            v.push(1 + rng.below(total));
        }
        v.sort_unstable();
        v.dedup();
        v
    };
    for n in points {
        partial_cut_case(seed, Some(n), policy)?;
    }
    Ok(())
}

// obligation: D7.1-10, I-meta-18 kind=sim suite=erase-partial-cut-sim
#[test]
fn a_crash_during_a_cut_that_seals_part_of_the_applied_entries_reopens_with_receipts_on_both_sides()
{
    let suite = Suite::new("erase-partial-cut-sim", partial_cut_sweep);
    sim::evidence(&suite, 0..4);
}

// Details of the erasure that no sweep above pins down (found by `cargo-mutants`, Task 1.9 Step 4).

// obligation: I-mut-8
#[test]
fn the_inventory_and_the_reclamation_of_a_latched_domain_refuse_as_latched() {
    let env = Env::new(901);
    let world: World<SimEvent> = World::new(Seed(901), WorldConfig::default());
    let mut group = env.open(&world, &ProbeState::new()).expect("open");
    group.latch_domain("a sibling member failed");
    let listed = group.residual();
    assert!(
        matches!(&listed, Err(fault) if fault.latched()),
        "the inventory of a latched domain was answered {:?}",
        listed.map(|files| files.len())
    );
    let reclaimed = group.reclaim(&NoGuard);
    assert!(
        matches!(&reclaimed, Err(fault) if fault.latched()),
        "the reclamation in a latched domain was answered {:?}",
        reclaimed.map(|report| report.files_removed)
    );
}

/// The path of the one sealed segment file that holds rows of `org`.
fn segment_of(env: &Env, org: Id) -> String {
    let found: Vec<String> = sim_files(&env.disk, DIR)
        .into_iter()
        .filter(|(path, bytes)| {
            path.ends_with(".seg")
                && segment::decode(bytes).is_ok_and(|(header, _)| header.org == org)
        })
        .map(|(path, _)| path)
        .collect();
    assert_eq!(found.len(), 1, "one sealed segment of the organization");
    found[0].clone()
}

/// How often an erasure opens the sealed segment of another organization, which is sealed beside the rows of the
/// organization of `t` (the same world every time): with a predicate that may touch the segments of the organization of
/// `t` (`touching`), or with one that touches no segment at all.
fn opens_of_the_segment_of_another_organization(touching: bool) -> u64 {
    let env = Env::new(902);
    let mut world: World<SimEvent> = World::new(Seed(902), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env.open(&world, &state).expect("open");
    let other = Tenant {
        org: id(9),
        project: id(10),
        source: id(11),
        producer: id(12),
    };
    let outcome = env.write(&mut world, &mut group, &other, 70, KEEP, 15);
    assert!(matches!(outcome, Some(Outcome::Applied(_))), "{outcome:?}");
    // the cut of the seed seals the rows of both organizations
    env.seed(&mut world, &mut group).expect("the data");
    let path = segment_of(&env, other.org);
    let name = path.rsplit('/').next().expect("a file name").to_owned();
    let before = state.opens_of(&name);
    // the rows of the organization of `t` expire as well as being denied
    let predicate = if touching {
        ErasePredicate {
            expired_through_ns: Some(ADMITTED + 8 * 24 * 3600 * 1_000_000_000),
            ..env.predicate()
        }
    } else {
        ErasePredicate {
            deny: None,
            ..env.predicate()
        }
    };
    group
        .erase(&mut world, &predicate, &NoGuard)
        .expect("erased");
    state.opens_of(&name) - before
}

// obligation: I-mut-8
#[test]
fn an_erasure_of_one_organization_does_not_open_the_sealed_segments_of_another() {
    // the verification of the root after the commit opens every live sealed file whoever is erased: the erasure of the
    // organization of `t` must open the segment of the other one no more often than an erasure that touches nothing
    let untouched = opens_of_the_segment_of_another_organization(false);
    let erasing_t = opens_of_the_segment_of_another_organization(true);
    assert_eq!(erasing_t, untouched);
}

/// The hook of the test of the verification after the root commit: at `root_committed` the pointer of the domain goes
/// back to the previous generation (a publication that did not take).
struct RollBackTheRoot {
    disk: SharedDisk<SimDisk>,
    pointer: Arc<std::sync::Mutex<Vec<u8>>>,
    rolled: Arc<std::sync::atomic::AtomicBool>,
}

impl CrashPoints for RollBackTheRoot {
    fn hit(&self, point: &'static str) {
        if point != "root_committed" {
            return;
        }
        let old = self
            .pointer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.disk.with(|d| {
            let file = d.open(Path::new("w/g30/CURRENT")).expect("the pointer");
            d.set_len(file, old.len() as u64).expect("a length");
            d.write_all_at(file, 0, &old).expect("the old pointer");
            d.sync_data(file).expect("sync");
        });
        self.rolled.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

// obligation: I-mut-8
#[test]
fn an_erasure_whose_root_is_not_the_one_it_published_latches_the_domain_instead_of_installing() {
    let env = Env::new(903);
    let mut world: World<SimEvent> = World::new(Seed(903), WorldConfig::default());
    let pointer = Arc::new(std::sync::Mutex::new(Vec::new()));
    let rolled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook = RollBackTheRoot {
        disk: env.disk.clone(),
        pointer: pointer.clone(),
        rolled: rolled.clone(),
    };
    let mut group = env
        .open_with_crash(&world, &ProbeState::new(), SharedCrash::new(hook))
        .expect("open");
    // rows of the window only: the erasure removes no sealed file (nothing is sealed and no snapshot is there yet)
    let dead = env.dead;
    for (who, no, marker, time) in [(dead, 1, DEAD, 10), (env.t, 2, KEEP, 40)] {
        let outcome = env.write(&mut world, &mut group, &who, no, marker, time);
        assert!(matches!(outcome, Some(Outcome::Applied(_))), "{outcome:?}");
    }
    env.deny(
        &mut world,
        &mut group,
        60,
        &[DeletePredicate::Project {
            project: dead.project,
        }],
    );
    *pointer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = sim_files(&env.disk, DIR)
        .into_iter()
        .find(|(path, _)| path == "w/g30/CURRENT")
        .expect("the pointer of the domain")
        .1;
    let erased = group.erase(&mut world, &env.predicate(), &NoGuard);
    assert!(
        rolled.load(std::sync::atomic::Ordering::SeqCst),
        "the hook ran at root_committed"
    );
    // the root read back is the previous generation: nothing is installed, and the domain fails closed
    assert!(
        matches!(&erased, Err(fault) if fault.latched()),
        "the erasure was answered {:?}",
        erased.map(|report| report.rows_erased)
    );
    assert!(group.residual().is_err(), "the domain is latched");
}
