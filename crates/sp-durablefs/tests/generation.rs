//! Generation roots: an all-or-nothing switch, a compare-and-swap, fail-closed validation, the verified point of
//! controller ruling R-2 (owner decision D15), the single owner (R-13), the store-wide latch (R-14) and recovery
//! (R-15). A `GenerationRoot` owns its disk, so the tests keep a `Shared` handle on the simulated disk to inspect and
//! damage the files and to crash it.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::{Ctl, Gate, ReadLog, Recorder, Rooted, Shared, bytes, child, put, scratch};
use sha2::{Digest, Sha256};
use sp_durablefs::raw::seal;
use sp_durablefs::{
    CURRENT_FILE, CorruptKind, CrashPoints, Domain, DurableDisk, Error, FULL_PASS_INTERVAL_MS,
    FullReason, GENERATION_POINTS, GenerationRoot, KillHarness, LivePaths, MANIFEST_FANOUT,
    MANIFEST_FILE, MAX_MANIFEST_SEGMENTS, MERGE_BUDGET_ENTRIES, ManifestSegment, Member,
    MutableFile, NoCrash, Opened, PassProgress, Publication, VERIFIED_FILE, Verification,
    VerifiedSet, pick_merge, pick_merge_forced, read_file, replace_atomically, sealed_path,
};
use sp_sim::sim;
use sp_sim::{CrashPolicy, Disk, DiskConfig, DiskError, Rng, SimDisk, Suite, World};

const DOM: &str = "dom";
const NOW: u64 = 1_800_000_000_000;

fn dom() -> &'static Path {
    Path::new(DOM)
}

/// The staged files of one generation: name inside the generation directory, content.
type Files = Vec<(String, Vec<u8>)>;

type Sim = Shared<SimDisk>;

fn sealed(n: u64, name: &str) -> String {
    sealed_path(n, name)
}

fn sim_with(cfg: DiskConfig, seed: sp_sim::Seed) -> Sim {
    Shared::new(SimDisk::standalone(cfg, seed))
}

fn sim_disk() -> Sim {
    sim_with(DiskConfig::default(), sp_sim::Seed(1))
}

/// Opens the domain on `disk` (the root owns it until it is dropped).
fn open_root<D: DurableDisk>(disk: D) -> Rooted<D> {
    open_gr(disk, DOM).expect("open the domain")
}

/// Opens the domain `DOM` on `disk` (the lifetime lock) and the generation root of the domain `name` on it.
fn open_gr<D: DurableDisk>(disk: D, name: &str) -> Result<Rooted<D>, Error> {
    Rooted::open(disk, DOM, name, NoCrash)
}

/// [`open_gr`] with crash points.
fn open_gr_crash<D: DurableDisk, C: CrashPoints + Clone>(
    disk: D,
    crash: C,
) -> Result<Rooted<D, C>, Error> {
    Rooted::open(disk, DOM, DOM, crash)
}

/// Opens the domain, reads the live generation and lets go of the domain again.
fn open<D: DurableDisk>(disk: D) -> Result<Option<Opened>, Error> {
    open_gr(disk, DOM)?.current()
}

fn open_ok<D: DurableDisk>(disk: D) -> Opened {
    open(disk)
        .expect("open the domain")
        .expect("a live generation")
}

/// Stages `files` as generation `n` through the root.
fn stage_all<D: Member, C: CrashPoints>(
    root: &mut GenerationRoot<D, C>,
    n: u64,
    files: &Files,
) -> Result<(), Error> {
    for (name, content) in files {
        root.stage_file(n, name, content)?;
    }
    Ok(())
}

fn publish<D: Member, C: CrashPoints>(
    root: &mut GenerationRoot<D, C>,
    n: u64,
    expected: Option<u64>,
    files: &Files,
    publication: &Publication,
) -> Result<sp_durablefs::Committed, Error> {
    stage_all(root, n, files)?;
    root.commit(n, expected, publication)
}

fn files(spec: &[(&str, usize, u8)]) -> Files {
    spec.iter()
        .map(|(name, len, tag)| {
            let content = (0..*len)
                .map(|i| ((i % 253) as u8).wrapping_add(*tag))
                .collect();
            ((*name).to_owned(), content)
        })
        .collect()
}

fn read_rel<D: DurableDisk + Clone>(disk: &D, rel: &str) -> Vec<u8> {
    read_file(&mut disk.clone(), &dom().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn exists<D: DurableDisk + Clone>(disk: &D, rel: &str) -> bool {
    read_file(&mut disk.clone(), &dom().join(rel)).is_ok()
}

fn plain() -> Publication {
    Publication::default()
}

fn record_of(domain: &str, opened: &Opened) -> VerifiedSet {
    VerifiedSet {
        domain: domain.to_owned(),
        root_digest: opened.generation.root_digest,
        cut: opened.generation.cut,
        full_pass_at_ms: 0,
        segments: opened
            .generation
            .manifest
            .iter()
            .map(|s| s.digest)
            .collect(),
    }
}

fn write_record<D: DurableDisk + Clone>(disk: &D, bytes: &[u8]) {
    replace_atomically(&mut disk.clone(), dom(), VERIFIED_FILE, bytes).expect("write the record");
}

fn root_file(n: u64) -> String {
    format!("{DOM}/root-{n:020}")
}

/// Generation 1 with sealed files `a` (5000 bytes) and `b` (3000 bytes), committed on a fresh domain.
fn generation_one<D: DurableDisk>(disk: D) {
    let mut root = open_root(disk);
    assert_eq!(root.current(), Ok(None));
    let first = files(&[("a", 5000, 1), ("b", 3000, 2)]);
    publish(
        &mut root,
        1,
        None,
        &first,
        &Publication { cut: 10, ..plain() },
    )
    .expect("commit generation 1");
}

fn flip(disk: &Sim, path: &str, offset: u64, bit: u8) {
    disk.with(|d| d.flip_bit(Path::new(path), offset, bit))
        .expect("flip");
}

fn truncate(disk: &Sim, path: &str, len: u64) {
    disk.with(|d| {
        let file = d.open(Path::new(path)).expect("open");
        d.set_len(file, len).expect("truncate");
    });
}

fn remove(disk: &Sim, path: &str) {
    disk.with(|d| d.remove(Path::new(path))).expect("remove");
}

// ---------------------------------------------------------------------------------------------------------------
// All or nothing

struct Plan {
    cfg: DiskConfig,
    first: Files,
    second: Files,
    third: Files,
    remove: Vec<String>,
}

impl Plan {
    fn publication2(&self) -> Publication {
        Publication {
            cut: 20,
            deny_generation: 2,
            mutable: vec![MutableFile {
                name: "wal-0".to_owned(),
                incarnation: 0xAB_CDEF,
                format_version: 1,
                initial_state: vec![9, 9],
            }],
            remove: self.remove.clone(),
        }
    }

    /// Every sealed file that generation `g` must have, by path.
    fn expected(&self, g: u64) -> Result<BTreeMap<String, Vec<u8>>, String> {
        let mut out = BTreeMap::new();
        let first = |out: &mut BTreeMap<String, Vec<u8>>, removed: &[String]| {
            for (name, content) in &self.first {
                let path = sealed(1, name);
                if !removed.contains(&path) {
                    out.insert(path, content.clone());
                }
            }
        };
        match g {
            1 => first(&mut out, &[]),
            2 => {
                first(&mut out, &self.remove);
                for (name, content) in &self.second {
                    out.insert(sealed(2, name), content.clone());
                }
            }
            3 => {
                for (name, content) in &self.third {
                    out.insert(sealed(3, name), content.clone());
                }
            }
            _ => return Err(format!("generation {g} is neither 1, 2 nor 3")),
        }
        Ok(out)
    }
}

fn plan(world: &mut World<()>) -> Plan {
    let sector = if world.rng().below(2) == 0 { 512 } else { 4096 };
    let set = |world: &mut World<()>, prefix: &str, max_files: u64| -> Files {
        let count = world.rng().between(1, max_files);
        (0..count)
            .map(|i| {
                let len = world.rng().between(1, 3 * sector as u64) as usize;
                (format!("{prefix}{i}"), bytes(world.rng(), len))
            })
            .collect()
    };
    let first = set(world, "s", 3);
    let second = set(world, "t", 2);
    let third = set(world, "u", 2);
    let mut remove = Vec::new();
    for (name, _) in &first {
        if world.rng().below(2) == 0 {
            remove.push(sealed(1, name));
        }
    }
    Plan {
        cfg: DiskConfig {
            sector_size: sector,
            ..DiskConfig::default()
        },
        first,
        second,
        third,
        remove,
    }
}

/// What a reopened domain must show: a generation of the plan with all its files, byte for byte.
fn check_reopened(sim: &Sim, plan: &Plan) -> Result<u64, String> {
    let opened = {
        let mut root = open_root(sim.clone());
        root.current()
            .map_err(|e| format!("the reopened domain is not valid: {e}"))?
            .ok_or("the reopened domain has no generation")?
    };
    let g = opened.generation.generation;
    let want = plan.expected(g)?;
    let got: Vec<&str> = opened
        .generation
        .sealed
        .iter()
        .map(|s| s.path.as_str())
        .collect();
    let want_paths: Vec<&str> = want.keys().map(String::as_str).collect();
    if got != want_paths {
        return Err(format!(
            "generation {g} lists {got:?}, expected {want_paths:?}"
        ));
    }
    for (path, content) in &want {
        let on_disk =
            read_file(&mut sim.clone(), &dom().join(path)).map_err(|e| format!("{path}: {e}"))?;
        if &on_disk != content {
            return Err(format!(
                "{path} of generation {g} has other content than was staged"
            ));
        }
    }
    if g == 2 {
        let publication = plan.publication2();
        if opened.generation.mutable != publication.mutable
            || opened.generation.cut != 20
            || opened.generation.deny_generation != 2
        {
            return Err("generation 2 does not carry what was published".to_owned());
        }
    }
    Ok(g)
}

/// Generation 1 of a plan, committed on a fresh domain.
fn plan_one<D: DurableDisk>(disk: D, plan: &Plan) -> Result<(), String> {
    let mut root = open_gr(disk, DOM).map_err(|e| format!("setup: {e}"))?;
    root.current().map_err(|e| format!("setup: {e}"))?;
    publish(
        &mut root,
        1,
        None,
        &plan.first,
        &Publication { cut: 10, ..plain() },
    )
    .map_err(|e| format!("setup: {e}"))?;
    Ok(())
}

fn commit_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let plan = plan(world);
    let cfg = plan.cfg.clone();

    // One dry run decides where the boundaries are and where `current_dir_synced` falls.
    let ctl = Ctl::new();
    let dry = Gate::new(sim_with(cfg.clone(), seed.fork("dry")), &ctl);
    plan_one(dry.clone(), &plan)?;
    let recorder = Recorder::new(&ctl);
    let mut root = open_gr_crash(dry, &recorder).map_err(|e| format!("dry run: {e}"))?;
    root.current().map_err(|e| e.to_string())?;
    ctl.begin(usize::MAX);
    publish(&mut root, 2, Some(1), &plan.second, &plan.publication2())
        .map_err(|e| format!("the dry run failed: {e}"))?;
    drop(root);
    let total = ctl.count();
    let synced_at = recorder.ops_at("current_dir_synced");
    if recorder.names() != GENERATION_POINTS {
        return Err(format!("points hit: {:?}", recorder.names()));
    }

    for k in 0..=total {
        for (i, policy) in [
            CrashPolicy::Lose,
            CrashPolicy::Keep,
            CrashPolicy::Subset,
            CrashPolicy::Subset,
        ]
        .into_iter()
        .enumerate()
        {
            let at = format!("boundary {k} of {total}, policy {policy:?} #{i}");
            let ctl = Ctl::new();
            let sim = sim_with(cfg.clone(), seed.fork(&format!("k{k}p{i}")));
            let disk = Gate::new(sim.clone(), &ctl);
            plan_one(disk.clone(), &plan)?;
            let mut root = open_root(disk);
            root.current().map_err(|e| format!("{at}: {e}"))?;
            ctl.begin(k);
            let result = publish(&mut root, 2, Some(1), &plan.second, &plan.publication2());
            drop(root);
            sim.with(|s| s.crash(policy));

            let g = check_reopened(&sim, &plan).map_err(|e| format!("{at}: {e}"))?;
            if k >= synced_at && g != 2 {
                return Err(format!(
                    "{at}: current_dir_synced was observed but generation {g} is live"
                ));
            }
            if k == total && result.is_err() {
                return Err(format!(
                    "{at}: nothing failed but the commit returned {result:?}"
                ));
            }

            // The domain keeps working after the restart: whatever the crash left unpublished is discarded and
            // the next generation commits.
            let mut root = open_root(sim.clone());
            root.current().map_err(|e| format!("{at}: {e}"))?;
            let next = if g == 1 {
                root.discard(2).map_err(|e| format!("{at}: discard: {e}"))?;
                publish(&mut root, 2, Some(1), &plan.second, &plan.publication2())
                    .map_err(|e| e.to_string())
            } else {
                plan_publication3(&plan).and_then(|p3| {
                    publish(&mut root, 3, Some(2), &plan.third, &p3).map_err(|e| e.to_string())
                })
            };
            next.map_err(|e| format!("{at}: the next commit failed: {e}"))?;
            drop(root);
            let now = check_reopened(&sim, &plan)
                .map_err(|e| format!("{at}: after the next commit: {e}"))?;
            if now != g + 1 {
                return Err(format!(
                    "{at}: generation {now} is live after committing {}",
                    g + 1
                ));
            }
        }
    }
    Ok(())
}

fn plan_publication3(plan: &Plan) -> Result<Publication, String> {
    // generation 3 keeps nothing of generation 2: its manifest segment removes every file of it
    Ok(Publication {
        cut: 30,
        remove: plan.expected(2)?.into_keys().collect(),
        ..plain()
    })
}

// obligation: I-fs-2 kind=sim suite=durablefs-generation-sim
#[test]
fn a_generation_commit_is_all_or_nothing() {
    let suite = Suite::new("durablefs-generation-sim", commit_sweep);
    sim::evidence(&suite, 0..32);
}

// obligation: I-fs-2 kind=process-kill suite=durablefs-generation-kill
#[test]
fn a_generation_commit_after_a_process_kill_is_old_or_new_with_all_its_files() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let _serial = common::serial();
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    for point in GENERATION_POINTS {
        let root = scratch(&format!("generation-{point}"));
        let root = root.to_str().expect("a UTF-8 scratch path");
        harness
            .kill_at(&child::scenario(&["generation", root, point]), point)
            .unwrap_or_else(|e| panic!("{point}: {e}"));
        let state = harness
            .run(&child::scenario(&["generation-check", root]))
            .unwrap_or_else(|e| {
                panic!("{point}: the fresh process could not open the domain: {e}")
            });
        assert!(
            state == "generation=1 ok" || state == "generation=2 ok",
            "{point}: the reopened domain is {state:?}, neither generation with all its files"
        );
        // The page cache survives a killed process: CURRENT names the new generation from the rename on.
        let expected = match point {
            "staged_files_synced" | "staged_dirs_synced" | "manifest_written" | "root_written" => {
                "generation=1 ok"
            }
            _ => "generation=2 ok",
        };
        assert_eq!(state, expected, "after a kill at {point}");
    }
}

/// The crash child: the test binary re-executes itself and runs only this test, with the scenario in the
/// environment (see `common::child`). In a normal run it does nothing and is ignored.
#[test]
#[ignore = "the crash child of the process-kill tests, run by KillHarness"]
fn crash_child_entry() {
    child::run_from_env();
}

// ---------------------------------------------------------------------------------------------------------------
// Compare-and-swap, single owner

// obligation: I-fs-4
#[test]
fn a_commit_is_a_compare_and_swap_on_the_expected_current_generation() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    root.current().expect("open");
    let current_before = read_rel(&disk, "CURRENT");

    let second = files(&[("t", 2000, 3)]);
    // Expecting no generation, or the wrong one, is refused and changes nothing.
    for expected in [None, Some(0), Some(2)] {
        let err = publish(&mut root, 2, expected, &second, &plain()).expect_err("stale");
        assert_eq!(
            err,
            Error::Stale { current: Some(1) },
            "expected {expected:?}"
        );
        assert_eq!(read_rel(&disk, "CURRENT"), current_before);
        assert!(
            !exists(&disk, "root-00000000000000000002"),
            "a refused commit must not write the root"
        );
        root.discard(2)
            .expect("discard what the refused attempt staged");
    }
    // A generation that is not newer is refused, before anything is staged.
    for n in [0, 1] {
        let err = publish(&mut root, n, Some(1), &second, &plain()).expect_err("not newer");
        assert!(
            matches!(err, Error::NotNewer { current: 1, .. } | Error::Invalid(_)),
            "{err:?}"
        );
        assert_eq!(read_rel(&disk, "CURRENT"), current_before);
    }
    assert_eq!(
        root.current()
            .expect("read")
            .expect("generation")
            .generation
            .generation,
        1
    );

    // The right expectation commits, and the committer's own view moves on.
    let committed = publish(&mut root, 2, Some(1), &second, &plain()).expect("commit 2");
    assert_eq!(committed.generation, 2);
    assert_eq!(
        root.current()
            .expect("read")
            .expect("generation")
            .generation
            .generation,
        2
    );
    let err = publish(&mut root, 3, Some(1), &files(&[("u", 10, 1)]), &plain()).expect_err("stale");
    assert_eq!(err, Error::Stale { current: Some(2) });
}

// obligation: I-fs-4
#[test]
fn a_handle_that_expects_an_outdated_generation_cannot_commit() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut first = open_root(disk.clone());
    first.current().expect("open");
    // While the first handle lives nobody else can open the domain: there is no second committer.
    assert!(matches!(
        Domain::open(disk.clone(), DOM).map(|_| ()),
        Err(Error::Owned)
    ));
    publish(&mut first, 2, Some(1), &files(&[("t", 100, 1)]), &plain()).expect("commit 2");
    drop(first);

    // A later handle that still believes generation 1 is current is refused: the swap reads the disk.
    let mut second = open_root(disk.clone());
    second.current().expect("open");
    let err =
        publish(&mut second, 3, Some(1), &files(&[("x", 100, 9)]), &plain()).expect_err("outdated");
    assert_eq!(err, Error::Stale { current: Some(2) });
    drop(second);
    let t = sealed(2, "t");
    assert!(open_ok(disk).generation.sealed.iter().any(|s| s.path == t));
}

// obligation: I-fs-8
#[test]
fn an_invalid_publication_is_refused_and_changes_nothing() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    // Before the current generation is read nothing can be compared with it, and nothing can be staged.
    assert_eq!(
        root.commit(2, Some(1), &plain()).expect_err("not opened"),
        Error::NotOpened
    );
    assert_eq!(
        root.stage_file(2, "t", b"x").expect_err("not opened"),
        Error::NotOpened
    );
    root.current().expect("open");
    let before = read_rel(&disk, "CURRENT");

    let bad: Vec<(&str, Publication)> = vec![
        (
            "remove of a file that is not sealed in the current generation",
            Publication {
                remove: vec![sealed(1, "nope")],
                ..plain()
            },
        ),
        (
            "remove inside the new generation",
            Publication {
                remove: vec![sealed(2, "t")],
                ..plain()
            },
        ),
        (
            "remove listed twice",
            Publication {
                remove: vec![sealed(1, "a"), sealed(1, "a")],
                ..plain()
            },
        ),
        (
            "duplicate mutable names",
            Publication {
                mutable: vec![
                    MutableFile {
                        name: "w".into(),
                        incarnation: 1,
                        format_version: 1,
                        initial_state: vec![],
                    },
                    MutableFile {
                        name: "w".into(),
                        incarnation: 2,
                        format_version: 1,
                        initial_state: vec![],
                    },
                ],
                ..plain()
            },
        ),
    ];
    for (what, publication) in &bad {
        let err =
            publish(&mut root, 2, Some(1), &files(&[("t", 10, 1)]), publication).expect_err(what);
        assert!(matches!(err, Error::Invalid(_)), "{what}: {err:?}");
        assert_eq!(read_rel(&disk, "CURRENT"), before, "{what}");
        assert!(
            read_file(&mut disk.clone(), Path::new(&root_file(2))).is_err(),
            "{what}: root written"
        );
        root.discard(2).expect("discard");
    }
    // `discard` refuses a generation that is live or older.
    for n in [0, 1] {
        assert!(root.discard(n).is_err(), "discard({n})");
    }
    assert_eq!(
        root.current()
            .expect("read")
            .expect("generation")
            .generation
            .generation,
        1
    );
    drop(root);
    assert_eq!(read_rel(&disk, &sealed(1, "a")).len(), 5000);
}

/// How many operations a commit of generation 2 issues before the `CURRENT` replacement is issued, and its position.
fn current_replace_position() -> usize {
    let ctl = Ctl::new();
    let disk = Gate::new(sim_disk(), &ctl);
    generation_one(disk.clone());
    let recorder = Recorder::new(&ctl);
    let mut root = open_gr_crash(disk, &recorder).expect("open");
    root.current().expect("open");
    ctl.begin(usize::MAX);
    publish(&mut root, 2, Some(1), &files(&[("t", 3000, 4)]), &plain()).expect("commit");
    drop(root);
    recorder.ops_at("current_replaced")
}

// obligation: I-fs-5, I-fs-13
#[test]
fn a_publication_whose_outcome_is_uncertain_fails_closed_until_reopen_decides() {
    let at = current_replace_position();
    // The rename of CURRENT is either on the medium or not: the marker's own directory sync can even make it durable,
    // so after any crash the live generation is 1 or 2. What is not optional is the acknowledgement.
    for policy in [CrashPolicy::Lose, CrashPolicy::Keep] {
        let ctl = Ctl::new();
        let sim = sim_disk();
        let disk = Gate::new(sim.clone(), &ctl);
        generation_one(disk.clone());
        let mut root = open_root(disk);
        root.current().expect("open");
        // The operation right after the rename is the directory sync: it fails.
        ctl.begin_failing(at);
        let err = publish(&mut root, 2, Some(1), &files(&[("t", 3000, 4)]), &plain())
            .expect_err("the directory sync fails");
        assert_eq!(
            err,
            Error::PublicationUncertain(DiskError::SyncFailed),
            "{policy:?}"
        );

        // Fail closed: every call is refused, staging included, although the disk works again.
        assert_eq!(
            root.stage_file(3, "u", b"x").unwrap_err(),
            Error::Uncertain,
            "{policy:?}"
        );
        assert_eq!(
            root.commit(3, Some(1), &plain()).unwrap_err(),
            Error::Uncertain
        );
        assert_eq!(
            root.commit(3, Some(2), &plain()).unwrap_err(),
            Error::Uncertain
        );
        assert_eq!(root.current().unwrap_err(), Error::Uncertain);
        assert_eq!(root.discard(3).unwrap_err(), Error::Uncertain);
        assert_eq!(root.background_pass().unwrap_err(), Error::Uncertain);
        drop(root);

        // A restart decides nothing by itself: the failure left a marker, and the domain is not served until the
        // operator acknowledges that the host was rebooted (R-15). Acknowledging forces full verification.
        sim.with(|s| s.crash(policy));
        let mut reopened = open_root(sim.clone());
        assert_eq!(
            reopened.current(),
            Err(Error::NeedsAcknowledgement),
            "{policy:?}"
        );
        assert_eq!(
            reopened.stage_file(3, "u", b"x"),
            Err(Error::NeedsAcknowledgement),
            "{policy:?}"
        );
        reopened.acknowledge_uncertain().expect("acknowledge");
        let opened = reopened.current().expect("reopen").expect("a generation");
        let live = opened.generation.generation;
        assert!(live == 1 || live == 2, "{policy:?}: generation {live}");
        assert_eq!(opened.verification, Verification::Full(FullReason::Absent));
        // ... and the domain is usable again. Generation 2 was staged by the failed attempt: the acknowledgement
        // abandoned it and burned its number, so the next generation is 3.
        publish(
            &mut reopened,
            3,
            Some(live),
            &files(&[("v", 50, 6)]),
            &plain(),
        )
        .expect("the next commit");
        drop(reopened);
        assert_eq!(open_ok(sim).generation.generation, 3);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Validation

// obligation: I-fs-3
#[test]
fn a_generation_root_that_fails_validation_is_corrupt_and_never_replaced_by_an_older_one() {
    // Two generations; generation 1 stays perfectly valid on disk, so a fallback to it would succeed.
    let two = || {
        let disk = sim_disk();
        generation_one(disk.clone());
        let mut root = open_root(disk.clone());
        root.current().expect("open");
        publish(
            &mut root,
            2,
            Some(1),
            &files(&[("t", 4000, 7)]),
            &Publication {
                remove: vec![sealed(1, "b")],
                ..plain()
            },
        )
        .expect("commit 2");
        drop(root);
        disk
    };
    let corrupt = |disk: &Sim, kind: CorruptKind, what: &str| {
        let mut root = open_root(disk.clone());
        match root.current() {
            Err(Error::Corrupt(c)) => assert_eq!(c.kind, kind, "{what}: {c:?}"),
            other => panic!("{what}: expected corruption, got {other:?}"),
        }
        // Nothing is served and nothing can be committed on top of an unvalidated root.
        assert_eq!(
            root.commit(3, Some(2), &plain()).unwrap_err(),
            Error::NotOpened,
            "{what}"
        );
    };

    let disk = two();
    assert_eq!(open_ok(disk).generation.generation, 2);

    let disk = two();
    flip(&disk, "dom/CURRENT", 8, 0);
    corrupt(&disk, CorruptKind::Current, "a flipped bit in CURRENT");

    let disk = two();
    let current = read_rel(&disk, "CURRENT");
    truncate(&disk, "dom/CURRENT", current.len() as u64 - 5);
    corrupt(&disk, CorruptKind::Current, "a truncated CURRENT");

    let disk = two();
    flip(&disk, &root_file(2), 20, 3);
    corrupt(&disk, CorruptKind::Root, "a flipped bit in the root");

    let disk = two();
    remove(&disk, &root_file(2));
    corrupt(&disk, CorruptKind::RootMissing, "a missing root");

    // A root that is valid but belongs to another domain is not this domain's.
    let disk = two();
    let mut foreign = open_gr(disk.clone(), "other").expect("open");
    assert!(matches!(foreign.current(), Err(Error::Corrupt(_))));
    drop(foreign);

    // Sealed files written since the verified point are verified at open: damage is found there.
    let disk = two();
    flip(&disk, &format!("dom/{}", sealed(2, "t")), 100, 1);
    corrupt(
        &disk,
        CorruptKind::SealedDigest,
        "a flipped byte in a new sealed file",
    );

    let disk = two();
    remove(&disk, &format!("dom/{}", sealed(2, "t")));
    corrupt(&disk, CorruptKind::SealedMissing, "a missing sealed file");

    let disk = two();
    truncate(&disk, &format!("dom/{}", sealed(2, "t")), 10);
    corrupt(&disk, CorruptKind::SealedLength, "a truncated sealed file");

    // A failed read is not corruption, and it is not an empty domain either: the open fails and serves nothing.
    let disk = two();
    disk.with(|d| d.fail_next_read(Path::new("dom/CURRENT")))
        .expect("arm");
    let mut root = open_root(disk.clone());
    assert_eq!(
        root.current().unwrap_err(),
        Error::Disk(DiskError::ReadFailed)
    );
    drop(root);

    // No CURRENT at all is a domain that never published.
    assert_eq!(open(sim_disk()), Ok(None));
}

// ---------------------------------------------------------------------------------------------------------------
// The verified point (R-2)

// obligation: O15-1, I-fs-3
#[test]
fn open_verifies_only_files_written_or_changed_since_the_verified_point() {
    let sim = sim_disk();
    let log = ReadLog::new(sim.clone());
    let reads = log.reads();
    generation_one(log.clone());
    let (a, b) = (sealed(1, "a"), sealed(1, "b"));
    reads.take();

    // No record yet: everything is verified once.
    let opened = open_ok(log.clone());
    assert_eq!(opened.verification, Verification::Full(FullReason::Absent));
    assert_eq!(opened.verified, vec![a.clone(), b.clone()]);
    let seen = reads.take();
    assert_eq!(seen.get(&format!("dom/{a}")), Some(&5000), "{seen:?}");
    assert_eq!(seen.get(&format!("dom/{b}")), Some(&3000), "{seen:?}");

    // The record now covers both files: opening again reads no sealed byte.
    let opened = open_ok(log.clone());
    assert_eq!(opened.verification, Verification::Incremental);
    assert!(opened.verified.is_empty(), "{:?}", opened.verified);
    let seen = reads.take();
    assert!(
        seen.keys()
            .all(|p| !p.contains("gen-") || p.ends_with("/MANIFEST")),
        "sealed files were read: {seen:?}"
    );

    // Generation 2 removes `b` and adds `c`: only `c` is new.
    let mut root = open_root(log.clone());
    root.current().expect("open");
    let c = sealed(2, "c");
    let committed = publish(
        &mut root,
        2,
        Some(1),
        &files(&[("c", 4000, 3)]),
        &Publication {
            remove: vec![b.clone()],
            ..plain()
        },
    )
    .expect("commit 2");
    assert_eq!(committed.record_error, None);
    drop(root);
    reads.take();
    let opened = open_ok(log.clone());
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.verified, vec![c.clone()]);
    let seen = reads.take();
    assert_eq!(seen.get(&format!("dom/{c}")), Some(&4000), "{seen:?}");
    assert!(
        !seen.contains_key(&format!("dom/{a}")),
        "a verified file was read again: {seen:?}"
    );

    // Now everything is verified; nothing is read.
    assert!(open_ok(log.clone()).verified.is_empty());
    reads.take();

    // A manifest segment whose digest in the record differs from the root's changed since the verified point: the
    // files it names are read.
    let opened = open_ok(log.clone());
    let mut record = record_of(DOM, &opened);
    record.segments[0][0] ^= 1;
    write_record(&log, &record.encode());
    reads.take();
    let opened = open_ok(log.clone());
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.verified, vec![a.clone()]);
    let seen = reads.take();
    assert_eq!(seen.get(&format!("dom/{a}")), Some(&5000), "{seen:?}");
    assert!(!seen.contains_key(&format!("dom/{c}")), "{seen:?}");

    // ... and a changed file that really differs from the root's digest is corrupt, found at open.
    let mut record = record_of(DOM, &open_ok(log.clone()));
    record.segments[0][0] ^= 1;
    write_record(&log, &record.encode());
    flip(&sim, &format!("dom/{a}"), 7, 2);
    let mut root = open_root(log.clone());
    match root.current() {
        Err(Error::Corrupt(c)) => assert_eq!(c.kind, CorruptKind::SealedDigest),
        other => panic!("expected corruption, got {other:?}"),
    }
}

// obligation: O15-1
#[test]
fn a_record_bound_to_the_parent_root_is_still_trusted_after_an_interrupted_commit() {
    let second = files(&[("c", 4000, 3)]);
    let carry = Publication {
        remove: vec![sealed(1, "b")],
        ..plain()
    };
    // A dry run finds the first operation after `CURRENT` is durable: it belongs to the record update.
    let after = {
        let ctl = Ctl::new();
        let dry = Gate::new(sim_disk(), &ctl);
        generation_one(dry.clone());
        open_ok(dry.clone());
        let recorder = Recorder::new(&ctl);
        let mut root = open_gr_crash(dry, &recorder).expect("open");
        root.current().expect("open");
        ctl.begin(usize::MAX);
        publish(&mut root, 2, Some(1), &second, &carry).expect("commit");
        drop(root);
        recorder.ops_at("current_dir_synced")
    };

    // The commit publishes; the record update that follows fails, so the record stays bound to generation 1's root.
    let ctl = Ctl::new();
    let sim = sim_disk();
    let gated = Gate::new(sim.clone(), &ctl);
    generation_one(gated.clone());
    open_ok(gated.clone());
    let mut root = open_root(gated);
    root.current().expect("open");
    ctl.begin_failing(after);
    let committed =
        publish(&mut root, 2, Some(1), &second, &carry).expect("the generation is published");
    assert!(
        committed.record_error.is_some(),
        "the record update was made to fail"
    );
    drop(root);

    let log = ReadLog::new(sim);
    let reads = log.reads();
    let opened = open_ok(log);
    // The record is bound to the parent root: it is trusted for the file that carried over, the new one is read.
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.verified, vec![sealed(2, "c")]);
    let seen = reads.take();
    assert!(
        !seen.contains_key(&format!("dom/{}", sealed(1, "a"))),
        "{seen:?}"
    );
}

// obligation: O15-1
#[test]
fn a_missing_unreadable_or_foreign_verified_set_record_forces_full_verification() {
    let all = vec![sealed(1, "a"), sealed(1, "b")];
    let baseline = || {
        let sim = sim_disk();
        let log = ReadLog::new(sim.clone());
        let reads = log.reads();
        generation_one(log.clone());
        assert_eq!(
            open_ok(log.clone()).verification,
            Verification::Full(FullReason::Absent)
        );
        assert_eq!(open_ok(log.clone()).verification, Verification::Incremental);
        reads.take();
        (sim, log, reads)
    };
    let expect_full =
        |log: &ReadLog<Sim>, reads: &common::Reads, reason: FullReason, what: &str| {
            let opened = open_ok(log.clone());
            assert_eq!(opened.verification, Verification::Full(reason), "{what}");
            assert_eq!(
                opened.verified, all,
                "{what}: every sealed file is verified"
            );
            let seen = reads.take();
            assert_eq!(
                seen.get(&format!("dom/{}", all[0])),
                Some(&5000),
                "{what}: {seen:?}"
            );
            assert_eq!(
                seen.get(&format!("dom/{}", all[1])),
                Some(&3000),
                "{what}: {seen:?}"
            );
            // The record is repaired by the full verification: the next open is incremental again.
            assert_eq!(
                open_ok(log.clone()).verification,
                Verification::Incremental,
                "{what}"
            );
            reads.take();
        };
    let record_path = format!("dom/{VERIFIED_FILE}");

    let (sim, log, reads) = baseline();
    remove(&sim, &record_path);
    expect_full(&log, &reads, FullReason::Absent, "missing");

    let (sim, log, reads) = baseline();
    sim.with(|d| d.fail_next_read(Path::new(&record_path)))
        .expect("arm");
    expect_full(&log, &reads, FullReason::Unreadable, "unreadable");

    let (sim, log, reads) = baseline();
    flip(&sim, &record_path, 12, 4);
    expect_full(&log, &reads, FullReason::Corrupt, "a flipped bit");

    let (sim, log, reads) = baseline();
    truncate(&sim, &record_path, 20);
    expect_full(&log, &reads, FullReason::Corrupt, "truncated");

    // A record with a valid checksum can still be foreign.
    let good = {
        let (_, log, _) = baseline();
        record_of(DOM, &open_ok(log))
    };
    let rechecksum = |mut body: Vec<u8>| {
        body.truncate(body.len() - 32);
        let digest: [u8; 32] = Sha256::digest(&body).into();
        body.extend_from_slice(&digest);
        body
    };

    let (sim, log, reads) = baseline();
    let mut other_format = good.encode();
    other_format[4] ^= 0x7f; // the format version
    write_record(&sim, &rechecksum(other_format));
    expect_full(
        &log,
        &reads,
        FullReason::Foreign,
        "a foreign format version",
    );

    let (sim, log, reads) = baseline();
    let other_domain = VerifiedSet {
        domain: "other".to_owned(),
        ..good.clone()
    };
    write_record(&sim, &other_domain.encode());
    expect_full(
        &log,
        &reads,
        FullReason::Foreign,
        "a record of another domain",
    );

    let (sim, log, reads) = baseline();
    let other_root = VerifiedSet {
        root_digest: [7; 32],
        ..good.clone()
    };
    write_record(&sim, &other_root.encode());
    expect_full(
        &log,
        &reads,
        FullReason::Foreign,
        "a record bound to another root",
    );
}

// obligation: O15-2, O15-3
#[test]
fn a_flipped_byte_in_an_old_verified_segment_is_found_by_the_background_pass_after_the_node_is_ready()
 {
    let sim = sim_disk();
    let mut root = open_root(sim.clone());
    assert_eq!(root.current(), Ok(None));
    let segments = files(&[
        ("seg-1", 6000, 1),
        ("seg-2", 7000, 2),
        ("seg-3", 2000, 3),
        ("snap", 500, 4),
    ]);
    publish(
        &mut root,
        1,
        None,
        &segments,
        &Publication { cut: 5, ..plain() },
    )
    .expect("commit");
    drop(root);
    // The first open verifies everything and records the verified point.
    assert_eq!(
        open_ok(sim.clone()).verification,
        Verification::Full(FullReason::Absent)
    );

    // Cold restart; then media damage inside the verified set (it outlives the restart).
    sim.with(|d| d.crash(CrashPolicy::Lose));
    flip(&sim, &format!("dom/{}", sealed(1, "seg-2")), 3333, 5);

    let log = ReadLog::new(sim.clone());
    let reads = log.reads();
    let mut node = open_root(log.clone());
    // The node becomes ready: the damaged file is covered by the verified point and is not read at open.
    let opened = node
        .current()
        .expect("the node is ready")
        .expect("a generation");
    assert_eq!(opened.verification, Verification::Incremental);
    assert!(opened.verified.is_empty());
    assert!(
        reads
            .take()
            .keys()
            .all(|p| !p.contains("gen-") || p.ends_with("/MANIFEST")),
        "open read sealed content"
    );

    // A pass is due at every startup, even though a previous pass completed long ago.
    assert!(node.pass_due(NOW));
    let mut pass = node.background_pass().expect("pass").expect("a generation");
    let mut verified = Vec::new();
    let failure = loop {
        match node.pass_step(&mut pass, NOW) {
            Ok(PassProgress::Verified(path)) => verified.push(path),
            Ok(PassProgress::Complete) => panic!("the pass completed over a damaged file"),
            Err(e) => break e,
        }
    };
    // The pass re-reads files the record vouches for, in order, and stops at the damaged one.
    assert_eq!(verified, vec![sealed(1, "seg-1")]);
    let damaged = sealed(1, "seg-2");
    match &failure {
        Error::FailedClosed(c) => {
            assert_eq!(c.kind, CorruptKind::SealedDigest);
            assert!(c.detail.contains(&damaged), "{c:?}");
        }
        other => panic!("expected the root to fail closed, got {other:?}"),
    }
    let seen = reads.take();
    assert_eq!(
        seen.get(&format!("dom/{}", sealed(1, "seg-1"))),
        Some(&6000),
        "{seen:?}"
    );
    assert!(
        !seen.contains_key(&format!("dom/{}", sealed(1, "seg-3"))),
        "the pass went on: {seen:?}"
    );

    // Fail-stop: the store refuses service from then on.
    assert!(matches!(node.current(), Err(Error::FailedClosed(_))));
    let next = files(&[("n", 10, 1)]);
    assert!(matches!(
        publish(&mut node, 2, Some(1), &next, &plain()),
        Err(Error::FailedClosed(_))
    ));
    assert!(matches!(
        node.background_pass(),
        Err(Error::FailedClosed(_))
    ));
    let mut again = pass;
    assert!(matches!(
        node.pass_step(&mut again, NOW),
        Err(Error::FailedClosed(_))
    ));
    drop(node);

    // And a restart cannot hide it from the next pass either: the record still vouches for the file, the pass finds it.
    let mut restarted = open_root(log);
    restarted.current().expect("ready again");
    let mut pass = restarted
        .background_pass()
        .expect("pass")
        .expect("a generation");
    let mut steps = 0;
    let found = loop {
        steps += 1;
        match restarted.pass_step(&mut pass, NOW) {
            Ok(PassProgress::Verified(_)) => {}
            Ok(PassProgress::Complete) => panic!("completed"),
            Err(e) => break e,
        }
    };
    assert_eq!(steps, 2);
    assert!(matches!(found, Error::FailedClosed(_)));
}

// obligation: O15-2
#[test]
fn a_full_pass_re_verifies_every_sealed_file_at_every_startup_and_at_least_daily() {
    let log = ReadLog::new(sim_disk());
    let reads = log.reads();
    generation_one(log.clone());
    open_ok(log.clone());
    reads.take();

    let mut node = open_root(log.clone());
    let opened = node.current().expect("open").expect("generation");
    assert!(
        opened.verified.is_empty(),
        "the verified point covers both files"
    );
    assert!(node.pass_due(NOW), "a pass is due at startup");
    let mut pass = node.background_pass().expect("pass").expect("generation");
    let mut seen = Vec::new();
    while let PassProgress::Verified(path) = node.pass_step(&mut pass, NOW).expect("a healthy pass")
    {
        seen.push(path);
    }
    assert_eq!(seen, vec![sealed(1, "a"), sealed(1, "b")]);
    let read = reads.take();
    assert_eq!(
        read.get(&format!("dom/{}", sealed(1, "a"))),
        Some(&5000),
        "{read:?}"
    );
    assert_eq!(
        read.get(&format!("dom/{}", sealed(1, "b"))),
        Some(&3000),
        "{read:?}"
    );

    // Done: the next pass is due a day later.
    assert!(!node.pass_due(NOW));
    assert!(!node.pass_due(NOW + FULL_PASS_INTERVAL_MS - 1));
    assert!(node.pass_due(NOW + FULL_PASS_INTERVAL_MS));
    drop(node);

    // A restart owes a pass again, whatever the record says about the last one.
    let mut restarted = open_root(log);
    restarted.current().expect("open");
    assert!(restarted.pass_due(NOW + 1));
    assert!(restarted.pass_due(NOW + FULL_PASS_INTERVAL_MS));
    let mut pass = restarted
        .background_pass()
        .expect("pass")
        .expect("generation");
    while restarted.pass_step(&mut pass, NOW + 1).expect("pass") != PassProgress::Complete {}
    assert!(!restarted.pass_due(NOW + 2));
    // The record carries the time of the last full pass across the next commit.
    let committed = publish(
        &mut restarted,
        2,
        Some(1),
        &files(&[("c", 10, 1)]),
        &plain(),
    )
    .expect("commit");
    assert_eq!(committed.record_error, None);
    assert!(
        !restarted.pass_due(NOW + 3),
        "a commit does not make the last pass any older"
    );
}

// obligation: O15-1
#[test]
fn the_verified_set_record_round_trips_and_refuses_what_it_did_not_write() {
    let record = VerifiedSet {
        domain: DOM.to_owned(),
        root_digest: [3; 32],
        cut: 9,
        full_pass_at_ms: NOW,
        segments: vec![[4; 32], [5; 32]],
    };
    let encoded = record.encode();
    assert_eq!(VerifiedSet::decode(&encoded), Ok(record));
    for cut in [0, 1, 31, 32, encoded.len() - 1] {
        assert_eq!(
            VerifiedSet::decode(&encoded[..cut]),
            Err(FullReason::Corrupt),
            "cut at {cut}"
        );
    }
    let mut flipped = encoded;
    flipped[10] ^= 1;
    assert_eq!(VerifiedSet::decode(&flipped), Err(FullReason::Corrupt));
}

// ---------------------------------------------------------------------------------------------------------------
// The store-wide latch (R-14), staging and burned generations

// obligation: I-fs-5, I-fs-12, I-fs-13
#[test]
fn a_sync_failure_on_any_file_latches_the_whole_domain() {
    let t = files(&[("t", 3000, 4)]);
    // Where the operations of one commit of generation 2 fall (staging included), from a dry run.
    let (staged, dirs, manifest_written, root_written, switched) = {
        let ctl = Ctl::new();
        let disk = Gate::new(sim_disk(), &ctl);
        generation_one(disk.clone());
        open_ok(disk.clone());
        let recorder = Recorder::new(&ctl);
        let mut root = open_gr_crash(disk, &recorder).expect("open");
        root.current().expect("open");
        ctl.begin(usize::MAX);
        publish(&mut root, 2, Some(1), &t, &plain()).expect("commit");
        drop(root);
        (
            recorder.ops_at("staged_files_synced"),
            recorder.ops_at("staged_dirs_synced"),
            recorder.ops_at("manifest_written"),
            recorder.ops_at("root_written"),
            recorder.ops_at("current_dir_synced"),
        )
    };
    // (what fails, the operation, whether it is the record update after the switch). The manifest segment is created,
    // written and synced; each file written after it is a temporary file: remove, create, write, sync.
    let variants = [
        ("a staged file sync", staged - 1, false),
        ("the manifest segment file sync", dirs + 2, false),
        ("the root file sync", manifest_written + 3, false),
        ("the CURRENT temporary file sync", root_written + 3, false),
        ("the record sync after the switch", switched + 3, true),
    ];
    for (what, at, after_switch) in variants {
        let ctl = Ctl::new();
        let sim = sim_disk();
        let disk = Gate::new(sim.clone(), &ctl);
        generation_one(disk.clone());
        open_ok(disk.clone());
        let mut root = open_root(disk);
        root.current().expect("open");
        ctl.begin_failing(at);
        let result = publish(&mut root, 2, Some(1), &t, &plain());
        let live = if after_switch {
            let committed = result.expect("the generation is published");
            assert_eq!(
                committed.record_error,
                Some(DiskError::SyncFailed),
                "{what}"
            );
            2
        } else {
            assert_eq!(result, Err(Error::Disk(DiskError::SyncFailed)), "{what}");
            1
        };
        // The whole domain is latched, not only the file whose sync failed: no later call of the object works,
        // staging included, although the disk behaves again.
        assert_eq!(root.stage_file(5, "u", b"x"), Err(Error::Latched), "{what}");
        assert_eq!(
            root.commit(5, Some(live), &plain()),
            Err(Error::Latched),
            "{what}"
        );
        assert_eq!(root.current(), Err(Error::Latched), "{what}");
        assert_eq!(root.discard(9), Err(Error::Latched), "{what}");
        assert_eq!(
            root.background_pass().unwrap_err(),
            Error::Latched,
            "{what}"
        );
        // The failure left its marker; another object is refused until the operator acknowledges, which forces a
        // full verification and clears the marker.
        assert!(exists(&sim, "UNCERTAIN"), "{what}");
        drop(root);
        let mut other = open_root(sim.clone());
        assert_eq!(other.current(), Err(Error::NeedsAcknowledgement), "{what}");
        other.acknowledge_uncertain().expect("acknowledge");
        let opened = other.current().expect("open").expect("a generation");
        assert_eq!(opened.generation.generation, live, "{what}");
        assert_eq!(
            opened.verification,
            Verification::Full(FullReason::Absent),
            "{what}"
        );
        assert!(!exists(&sim, "UNCERTAIN"), "{what}");
    }

    // The record sync of `current` itself (a domain with no record yet) latches too.
    let ctl = Ctl::new();
    let disk = Gate::new(sim_disk(), &ctl);
    generation_one(disk.clone());
    let mut root = open_root(disk);
    ctl.begin_failing(3);
    assert_eq!(root.current(), Err(Error::Disk(DiskError::SyncFailed)));
    assert_eq!(root.current(), Err(Error::Latched));
    assert_eq!(root.commit(2, Some(1), &plain()), Err(Error::Latched));
}

// obligation: I-fs-14
#[test]
fn staging_is_refused_when_the_domain_is_not_open_or_is_latched() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    // Not read yet: nothing to compare the generation number with.
    assert_eq!(root.stage_file(2, "t", b"x"), Err(Error::NotOpened));
    root.current().expect("open");
    root.stage_file(2, "t", b"data")
        .expect("an open domain stages");
    // A generation that is not newer than the current one is not staged, so it cannot pollute a live directory.
    for n in [0, 1] {
        assert!(
            matches!(
                root.stage_file(n, "x", b"x"),
                Err(Error::Invalid(_) | Error::NotNewer { .. })
            ),
            "generation {n}"
        );
    }
    assert!(
        !exists(&disk, &sealed(1, "x")),
        "a live generation was written to"
    );

    // A sync failure on the staged file latches the object: from then on every stage call refuses.
    disk.with(|d| d.fail_next_sync_data(&dom().join(sealed(2, "t"))))
        .expect("arm");
    assert_eq!(
        root.commit(2, Some(1), &plain()),
        Err(Error::Disk(DiskError::SyncFailed))
    );
    for (n, name) in [(2, "more"), (3, "u"), (2, "t")] {
        assert_eq!(
            root.stage_file(n, name, b"x"),
            Err(Error::Latched),
            "generation {n} file {name}"
        );
    }
    assert!(
        !exists(&disk, &sealed(3, "u")),
        "a latched object wrote a staged file"
    );
}

// obligation: I-fs-14
#[test]
fn a_failed_stage_is_burned_and_no_later_handle_can_reuse_it() {
    let t = files(&[("t", 3000, 4)]);
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    root.current().expect("open");
    stage_all(&mut root, 2, &t).expect("stage");
    disk.with(|d| d.fail_next_sync_data(&dom().join(sealed(2, "t"))))
        .expect("arm");
    assert_eq!(
        root.commit(2, Some(1), &plain()),
        Err(Error::Disk(DiskError::SyncFailed))
    );
    // The number is burned: recorded durably.
    assert!(exists(&disk, "BURNED-00000000000000000002"));
    drop(root);

    // A fresh handle opens the domain only after the acknowledgement; the failed stage is gone and its number refused.
    let mut fresh = open_root(disk.clone());
    assert_eq!(fresh.current(), Err(Error::NeedsAcknowledgement));
    fresh.acknowledge_uncertain().expect("acknowledge");
    fresh.current().expect("open").expect("generation 1");
    assert_eq!(
        fresh.stage_file(2, "t", b"fresh content"),
        Err(Error::StagedSyncFailed { generation: 2 })
    );
    assert_eq!(
        fresh.commit(2, Some(1), &plain()),
        Err(Error::StagedSyncFailed { generation: 2 })
    );
    // The acknowledgement abandoned what the failed attempt left behind.
    assert_eq!(
        disk.list(&dom().join(format!("gen-{:020}", 2))),
        Ok(vec![]),
        "the failed stage was not abandoned"
    );
    // The next number works.
    publish(&mut fresh, 3, Some(1), &t, &plain()).expect("a new generation number commits");
    drop(fresh);
    assert_eq!(open_ok(disk).generation.generation, 3);
}

// obligation: I-fs-14
#[test]
fn a_lost_burn_record_does_not_let_a_failed_stage_be_committed_after_the_acknowledgement() {
    let t = files(&[("t", 3000, 4)]);
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    root.current().expect("open");
    stage_all(&mut root, 2, &t).expect("stage");
    disk.with(|d| d.fail_next_sync_data(&dom().join(sealed(2, "t"))))
        .expect("arm");
    assert!(root.commit(2, Some(1), &plain()).is_err());
    drop(root);
    // The burn record is lost (the disk was failing when it was written, or it was never durable).
    remove(&disk, "dom/BURNED-00000000000000000002");

    let mut fresh = open_root(disk.clone());
    fresh.acknowledge_uncertain().expect("acknowledge");
    fresh.current().expect("open");
    // What the failed attempt staged is gone, so nothing hashed from surviving bytes can be published.
    assert_eq!(
        disk.list(&dom().join(format!("gen-{:020}", 2))),
        Ok(vec![]),
        "the failed stage survived the acknowledgement"
    );
    assert_eq!(
        fresh.commit(2, Some(1), &plain()).map(|c| c.generation),
        Ok(2),
        "an empty generation commits only what is staged now"
    );
    drop(fresh);
    assert!(
        open_ok(disk.clone())
            .generation
            .sealed
            .iter()
            .all(|s| !s.path.contains("gen-00000000000000000002/t")),
        "the failed stage was published"
    );
}

// obligation: I-fs-14
#[test]
fn a_failed_stage_write_burns_the_number() {
    let t = files(&[("t", 3000, 4)]);
    let ctl = Ctl::new();
    let sim = sim_disk();
    let disk = Gate::new(sim.clone(), &ctl);
    generation_one(disk.clone());
    let mut root = open_root(disk);
    root.current().expect("open");
    // The write of the staged file fails: a partial file may be left in the staging directory.
    ctl.begin_failing(1);
    assert!(root.stage_file(2, "t", &t[0].1).is_err());
    assert_eq!(
        root.stage_file(2, "u", b"other"),
        Err(Error::StagedSyncFailed { generation: 2 })
    );
    assert_eq!(
        root.commit(2, Some(1), &plain()),
        Err(Error::StagedSyncFailed { generation: 2 })
    );
    assert!(exists(&sim, "BURNED-00000000000000000002"));
    // The object is not latched by it, and the next number is fine.
    publish(&mut root, 3, Some(1), &t, &plain()).expect("the next number commits");
}

// obligation: I-fs-5, I-fs-12
#[test]
fn a_staged_generation_whose_sync_failed_can_never_be_committed() {
    // A failure the disk itself latches (the simulator latches the inode): the staged files are never certified,
    // not by this object, and not by another one after the operator's acknowledgement.
    let t = files(&[("t", 3000, 4)]);
    let sim = sim_disk();
    generation_one(sim.clone());
    let mut root = open_root(sim.clone());
    root.current().expect("open");
    stage_all(&mut root, 2, &t).expect("stage");
    sim.with(|d| d.fail_next_sync_data(&dom().join(sealed(2, "t"))))
        .expect("arm");
    assert_eq!(
        root.commit(2, Some(1), &plain()),
        Err(Error::Disk(DiskError::SyncFailed))
    );
    assert_eq!(root.commit(2, Some(1), &plain()), Err(Error::Latched));
    drop(root);
    let mut other = open_root(sim.clone());
    assert_eq!(other.current(), Err(Error::NeedsAcknowledgement));
    other.acknowledge_uncertain().expect("acknowledge");
    other.current().expect("open");
    assert_eq!(
        other.commit(2, Some(1), &plain()),
        Err(Error::StagedSyncFailed { generation: 2 })
    );
    assert!(!read_rel(&sim, "CURRENT").is_empty());
}

// obligation: I-fs-8
#[test]
fn only_plain_file_names_can_be_staged() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    root.current().expect("open");
    for name in ["", ".", "..", "a/b", "/abs", "sub/", MANIFEST_FILE] {
        let refused = root.stage_file(1, name, b"x");
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{name:?}: {refused:?}"
        );
    }
    assert_eq!(
        disk.list(&dom().join(format!("gen-{:020}", 1))),
        Ok(vec![]),
        "nothing was created"
    );
    root.stage_file(1, "seg", b"data").expect("a plain name");
    assert_eq!(
        disk.list(&dom().join(format!("gen-{:020}", 1))),
        Ok(vec!["seg".to_owned()])
    );
}

/// A domain whose failed stage of generation 2 is durable on the disk and which carries its `UNCERTAIN` marker: the
/// state an operator acknowledges after a reboot.
fn latched_domain_with_a_durable_failed_stage(sim: &Sim) {
    generation_one(sim.clone());
    let mut root = open_root(sim.clone());
    root.current().expect("open");
    stage_all(&mut root, 2, &files(&[("t", 3000, 4)])).expect("stage");
    sim.with(|d| d.fail_next_sync_data(&dom().join(sealed(2, "t"))))
        .expect("arm");
    assert!(root.commit(2, Some(1), &plain()).is_err());
    drop(root);
    assert!(exists(sim, "UNCERTAIN"), "the latch left no marker");
    sim.with(|d| {
        for dir in [
            format!("dom/gen-{:020}", 2),
            "dom".to_owned(),
            String::new(),
        ] {
            d.sync_dir(Path::new(&dir)).expect("sync");
        }
    });
}

/// A crash at every operation boundary of the acknowledgement, under every crash policy: the marker never goes
/// before the abandoned stage is gone for good.
fn acknowledge_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let sector = if world.rng().below(2) == 0 { 512 } else { 4096 };
    let cfg = DiskConfig {
        sector_size: sector,
        ..DiskConfig::default()
    };
    let staging = dom().join(format!("gen-{:020}", 2));

    // A dry run: how many operations the acknowledgement issues.
    let ctl = Ctl::new();
    let sim = sim_with(cfg.clone(), seed.fork("dry"));
    latched_domain_with_a_durable_failed_stage(&sim);
    if sim.list(&staging) != Ok(vec!["t".to_owned()]) {
        return Err("the setup left no staged file to abandon".to_owned());
    }
    let mut root =
        open_gr(Gate::new(sim.clone(), &ctl), DOM).map_err(|e| format!("dry run: {e}"))?;
    ctl.begin(usize::MAX);
    root.acknowledge_uncertain()
        .map_err(|e| format!("the dry run failed: {e}"))?;
    drop(root);
    let total = ctl.count();

    for k in 0..=total {
        for (i, policy) in [
            CrashPolicy::Lose,
            CrashPolicy::Keep,
            CrashPolicy::Subset,
            CrashPolicy::Subset,
        ]
        .into_iter()
        .enumerate()
        {
            let at = format!("boundary {k} of {total}, policy {policy:?} #{i}");
            let ctl = Ctl::new();
            let sim = sim_with(cfg.clone(), seed.fork(&format!("a{k}p{i}")));
            latched_domain_with_a_durable_failed_stage(&sim);
            let mut root =
                open_gr(Gate::new(sim.clone(), &ctl), DOM).map_err(|e| format!("{at}: {e}"))?;
            ctl.begin(k);
            let result = root.acknowledge_uncertain();
            drop(root);
            sim.with(|d| d.crash(policy));

            let marker = exists(&sim, "UNCERTAIN");
            let staged = sim.list(&staging).map_err(|e| format!("{at}: {e}"))?;
            if !marker && (!staged.is_empty() || exists(&sim, "root-00000000000000000002")) {
                return Err(format!(
                    "{at}: the marker is gone but the failed stage came back: {staged:?}"
                ));
            }
            if k == total && (result.is_err() || marker) {
                return Err(format!(
                    "{at}: nothing failed but the acknowledgement left {result:?}, marker {marker}"
                ));
            }

            // Whatever the crash left, the domain recovers: acknowledge again if the marker survived.
            let mut again = open_gr(sim.clone(), DOM).map_err(|e| format!("{at}: reopen: {e}"))?;
            if marker {
                if again.current() != Err(Error::NeedsAcknowledgement) {
                    return Err(format!("{at}: the marker survived but the domain opened"));
                }
                again
                    .acknowledge_uncertain()
                    .map_err(|e| format!("{at}: the second acknowledgement failed: {e}"))?;
            }
            let generation = again
                .current()
                .map_err(|e| format!("{at}: after recovery: {e}"))?
                .map(|o| o.generation.generation);
            if generation != Some(1) {
                return Err(format!("{at}: generation {generation:?} is live"));
            }
            if !sim.list(&staging).map_err(|e| e.to_string())?.is_empty() {
                return Err(format!("{at}: the failed stage survived the recovery"));
            }
        }
    }
    Ok(())
}

// obligation: I-fs-16 kind=sim suite=durablefs-ack-sim
#[test]
fn the_acknowledgement_deletes_the_failed_stage_durably_before_it_removes_the_marker() {
    let suite = Suite::new("durablefs-ack-sim", acknowledge_sweep);
    sim::evidence(&suite, 0..16);
}

// ---------------------------------------------------------------------------------------------------------------
// The incremental manifest (Task 1.6b, review finding I5 of Task 1.6)

fn name_of(g: u64) -> String {
    format!("f{g}")
}

/// Commits generation `n` on top of `n - 1`: the files `fs`, with `cut` as its cut.
fn commit_files<D: Member, C: CrashPoints>(
    root: &mut GenerationRoot<D, C>,
    n: u64,
    fs: &Files,
    cut: u64,
) -> sp_durablefs::Committed {
    publish(
        root,
        n,
        n.checked_sub(1).filter(|p| *p > 0),
        fs,
        &Publication { cut, ..plain() },
    )
    .expect("commit")
}

/// The merge a store runs after each cut: the generation number that is live afterwards, and the merge if one ran.
fn merge_after<D: Member, C: CrashPoints>(
    root: &mut GenerationRoot<D, C>,
    live: u64,
) -> (u64, Option<sp_durablefs::Committed>) {
    match root.merge_manifest(live + 1, Some(live)).expect("merge") {
        Some(done) => (live + 1, Some(done)),
        None => (live, None),
    }
}

/// The bytes the commit of the file number `history + 1` (one new sealed file, every earlier file kept) hands to the disk
/// after `history` commits that each added one sealed file, each followed by the merge a store runs (accounted apart).
fn commit_bytes_after(history: u64) -> (u64, usize) {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    let mut live = 0u64;
    for i in 1..=history + 1 {
        let before = disk.with(|d| Disk::bytes_submitted(d));
        let committed = commit_files(
            &mut root,
            live + 1,
            &files(&[(&name_of(i), 300, i as u8)]),
            i,
        );
        live += 1;
        if i == history + 1 {
            return (
                disk.with(|d| Disk::bytes_submitted(d)) - before,
                committed.segments,
            );
        }
        live = merge_after(&mut root, live).0;
        if i == 1 {
            // establish the verified-set record
            root.current().expect("open").expect("a generation");
        }
    }
    unreachable!("the loop returns at the last commit")
}

// obligation: I-fs-20
#[test]
fn the_bytes_of_a_commit_do_not_grow_with_the_number_of_sealed_files_behind_it() {
    // The commit writes the file (300 bytes), its manifest segment, the root, CURRENT and the record (established by
    // the open after the first commit, so that the probe sees an O(history) rewrite of it): a fixed part of about 700
    // bytes and about 56 (root) + 32 (record) bytes for each manifest segment the root references. The number of
    // segments is bounded by the merges, not by the number of files.
    let arms: Vec<(u64, u64, usize)> = [8u64, 160, 1_000]
        .into_iter()
        .map(|history| {
            let (bytes, segments) = commit_bytes_after(history);
            (history, bytes, segments)
        })
        .collect();
    eprintln!("bytes of a commit of one new file (history, bytes, manifest segments): {arms:?}");
    let fixed_budget = 800 + 100 * MAX_MANIFEST_SEGMENTS as u64;
    for (history, bytes, segments) in arms {
        assert!(
            bytes <= 800 + 100 * segments as u64,
            "{bytes} bytes for a commit with {segments} manifest segments after {history} files"
        );
        assert!(
            segments <= MAX_MANIFEST_SEGMENTS && bytes <= fixed_budget,
            "{bytes} bytes (one budget of {fixed_budget}) after {history} files"
        );
    }
}

// obligation: I-fs-24
#[test]
fn over_a_thousand_commits_of_twenty_files_the_manifest_stays_bounded_and_every_merge_is_within_its_budget()
 {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    let (mut live, mut most_segments, mut most_merge_bytes, mut merges) =
        (0u64, 0usize, 0u64, 0u32);
    for i in 1..=1_000u64 {
        let fs: Files = (0..20usize)
            .map(|j| (format!("f{i}-{j:02}"), vec![(i % 251) as u8; 40 + j]))
            .collect();
        let committed = commit_files(&mut root, live + 1, &fs, i);
        live += 1;
        most_segments = most_segments.max(committed.segments);
        let before = disk.with(|d| Disk::bytes_submitted(d));
        let (next, merged) = merge_after(&mut root, live);
        live = next;
        if let Some(done) = merged {
            merges += 1;
            most_segments = most_segments.max(done.segments);
            most_merge_bytes =
                most_merge_bytes.max(disk.with(|d| Disk::bytes_submitted(d)) - before);
        }
    }
    eprintln!(
        "1,000 commits of 20 files: at most {most_segments} manifest segments, {merges} merges, the largest wrote {most_merge_bytes} bytes"
    );
    assert!(
        most_segments <= MAX_MANIFEST_SEGMENTS,
        "{most_segments} manifest segments"
    );
    // an entry is a path of about 30 bytes, its length and its digest: the budget bounds what a merge writes
    assert!(
        most_merge_bytes <= MERGE_BUDGET_ENTRIES * 128 + 16 * 1024,
        "a merge wrote {most_merge_bytes} bytes"
    );
    assert!(merges > 100, "{merges} merges");
    drop(root);
    let opened = open_ok(disk);
    assert_eq!(opened.generation.sealed.len(), 20_000);
    assert_eq!(opened.generation.generation, live);
    assert!(opened.generation.manifest.len() <= MAX_MANIFEST_SEGMENTS);
}

fn segment(generation: u64, level: u32, entries: u32, tag: u8) -> ManifestSegment {
    ManifestSegment {
        generation,
        level,
        entries,
        len: 100,
        digest: [tag; 32],
    }
}

// obligation: I-fs-24
#[test]
fn the_merge_picker_takes_the_lowest_level_within_the_budget_and_never_mixes_verified_and_unverified()
 {
    let none = |_: &[u8; 32]| false;
    let at = |level: u32, entries: u32, n: usize| -> Vec<ManifestSegment> {
        (0..n)
            .map(|i| segment(i as u64 + 1, level, entries, i as u8 + 1))
            .collect()
    };
    // fewer neighbours than the fanout: nothing; the fanout of one level: those
    assert_eq!(pick_merge(&at(0, 1, MANIFEST_FANOUT - 1), &none), None);
    assert_eq!(
        pick_merge(&at(0, 1, MANIFEST_FANOUT), &none),
        Some(0..MANIFEST_FANOUT)
    );
    // the lowest level goes first, wherever it is
    let mut mixed = at(1, 4, MANIFEST_FANOUT);
    mixed.extend(at(0, 1, MANIFEST_FANOUT));
    assert_eq!(
        pick_merge(&mixed, &none),
        Some(MANIFEST_FANOUT..2 * MANIFEST_FANOUT)
    );
    // neighbours of different levels are not merged
    let mut staircase = at(2, 1, 2);
    staircase.extend(at(1, 1, 2));
    assert_eq!(pick_merge(&staircase, &none), None);
    // the budget: four segments whose entries do not fit stay as they are
    let big = (MERGE_BUDGET_ENTRIES as u32) / MANIFEST_FANOUT as u32 + 1;
    assert_eq!(pick_merge(&at(0, big, MANIFEST_FANOUT), &none), None);
    assert_eq!(
        pick_merge(&at(0, big - 1, MANIFEST_FANOUT), &none),
        Some(0..MANIFEST_FANOUT)
    );
    // verified and unverified segments stay apart: of eight segments of one level, two verified and six not, the
    // window of four that is merged holds the unverified ones only
    let eight = at(0, 1, 8);
    let two_verified = |digest: &[u8; 32]| digest[0] <= 2;
    assert_eq!(
        pick_merge(&eight, &two_verified),
        Some(2..2 + MANIFEST_FANOUT)
    );
    let three_verified = |digest: &[u8; 32]| digest[0] <= 3;
    assert_eq!(
        pick_merge(&eight, &three_verified),
        Some(3..3 + MANIFEST_FANOUT)
    );
    // ... and with verified and unverified alternating nothing is alike
    let alternate = |digest: &[u8; 32]| digest[0].is_multiple_of(2);
    assert_eq!(pick_merge(&eight, &alternate), None);
    // above half the bound the root is merged pair by pair: the cheapest neighbours of one status within the budget
    let mut over: Vec<ManifestSegment> = (0..=MAX_MANIFEST_SEGMENTS / 2)
        .map(|i| segment(i as u64 + 1, (i % 2) as u32, 1_000 + i as u32, i as u8))
        .collect();
    over[10].entries = 1;
    over[11].entries = 1;
    // pairs are the last resort of a forced merge only; the ordinary merge leaves them
    assert_eq!(pick_merge(&over, &none), None);
    assert_eq!(pick_merge_forced(&over, &none), Some(10..12));
    // segments too large for any pair stay as they are: the budget is a bound, not a preference
    let huge: Vec<ManifestSegment> = (0..=MAX_MANIFEST_SEGMENTS / 2)
        .map(|i| {
            segment(
                i as u64 + 1,
                (i % 2) as u32,
                MERGE_BUDGET_ENTRIES as u32,
                i as u8,
            )
        })
        .collect();
    assert_eq!(pick_merge(&huge, &none), None);
    // at half the bound nothing is merged pair by pair
    over.pop();
    assert_eq!(pick_merge(&over, &none), None);
}

// obligation: I-fs-27
#[test]
fn a_forced_merge_at_the_bound_makes_room_whatever_the_sizes_and_never_mixes_status() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    let bound = MAX_MANIFEST_SEGMENTS as u64;
    for g in 1..=bound {
        commit_files(&mut root, g, &files(&[(&name_of(g), 10, g as u8)]), g);
    }
    assert_eq!(root.manifest_segments(), MAX_MANIFEST_SEGMENTS);
    // verified ones (the record exists after an open) and unverified ones stay apart
    let merged = root
        .merge_next(Some(bound), true)
        .expect("merge")
        .expect("a forced merge is always possible");
    assert!(merged.segments < MAX_MANIFEST_SEGMENTS, "{merged:?}");
    drop(root);
    let opened = open_ok(disk);
    assert_eq!(opened.generation.manifest.len(), merged.segments);
    assert_eq!(opened.generation.sealed.len(), MAX_MANIFEST_SEGMENTS);
}

/// What a store does around a commit (ruling R-24): above half the bound tiered merges without the budget until the root
/// is at or below it, the commit, and an ordinary merge after it. Returns the live generation and the bytes the whole
/// step handed to the disk, merges included.
fn store_step<D: Member, C: CrashPoints>(
    root: &mut GenerationRoot<D, C>,
    disk: &Sim,
    mut live: u64,
    fs: &Files,
    cut: u64,
) -> (u64, u64) {
    let before = disk.with(|d| Disk::bytes_submitted(d));
    let expected = |live: u64| (live > 0).then_some(live);
    while root.manifest_segments() > MAX_MANIFEST_SEGMENTS / 2 {
        let Some(done) = root.merge_next(expected(live), true).expect("a merge") else {
            break;
        };
        live = done.generation;
    }
    publish(
        root,
        live + 1,
        expected(live),
        fs,
        &Publication { cut, ..plain() },
    )
    .expect("a cut is never refused for the capacity of the manifest");
    live += 1;
    if let Some(done) = root.merge_next(expected(live), false).expect("merge") {
        live = done.generation;
    }
    (live, disk.with(|d| Disk::bytes_submitted(d)) - before)
}

// obligation: I-fs-27
#[test]
fn over_ten_thousand_commits_none_is_refused_and_the_bytes_per_commit_are_amortized() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    let (mut live, mut window, mut worst, mut windows) = (0u64, 0u64, 0u64, Vec::new());
    for i in 1..=10_000u64 {
        let fs: Files = (0..4usize)
            .map(|j| (format!("f{i}-{j}"), vec![(i % 251) as u8; 40 + j]))
            .collect();
        let (next, bytes) = store_step(&mut root, &disk, live, &fs, i);
        live = next;
        window += bytes;
        worst = worst.max(bytes);
        assert!(root.manifest_segments() <= MAX_MANIFEST_SEGMENTS);
        if i % 1_000 == 0 {
            windows.push(window / 1_000);
            window = 0;
        }
    }
    eprintln!(
        "10,000 commits of 4 files: average bytes per commit in each window of 1,000 {windows:?}, the worst commit {worst}"
    );
    // one fixed budget for the average of any 1,000 commits; the worst single commit is reported, not bounded by it
    for average in &windows {
        assert!(*average <= 8 * 1024, "{windows:?}");
    }
    drop(root);
    let opened = open_ok(disk);
    assert_eq!(opened.generation.sealed.len(), 40_000);
    assert!(opened.generation.manifest.len() <= MAX_MANIFEST_SEGMENTS);
}

// obligation: I-fs-27
#[test]
fn a_commit_at_the_segment_bound_is_never_refused() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    let bound = MAX_MANIFEST_SEGMENTS as u64;
    for g in 1..=bound {
        commit_files(&mut root, g, &files(&[(&name_of(g), 10, g as u8)]), g);
    }
    // a cut is never refused for the capacity of the manifest (ruling R-24)
    let n = bound + 1;
    publish(&mut root, n, Some(bound), &files(&[("x", 10, 1)]), &plain())
        .expect("a commit at the bound goes through");
}

/// A domain whose generations 1 to 4 were verified at open and 5 to 8 were not, merged as a store would: the first four
/// into one manifest segment (generation 9), the others into another (generation 10).
fn merged_domain(log: &ReadLog<Sim>) {
    let mut root = open_root(log.clone());
    assert_eq!(root.current(), Ok(None));
    for g in 1..=4u64 {
        commit_files(
            &mut root,
            g,
            &files(&[(&name_of(g), 1000 + g as usize, g as u8)]),
            g,
        );
    }
    let opened = root.current().expect("open").expect("a generation");
    assert_eq!(opened.verified.len(), 4);
    for g in 5..=8u64 {
        commit_files(
            &mut root,
            g,
            &files(&[(&name_of(g), 1000 + g as usize, g as u8)]),
            g,
        );
    }
    let first = root
        .merge_manifest(9, Some(8))
        .expect("merge")
        .expect("a merge is due");
    assert_eq!((first.generation, first.segments), (9, 5));
    let second = root
        .merge_manifest(10, Some(9))
        .expect("merge")
        .expect("a merge is due");
    assert_eq!((second.generation, second.segments), (10, 2));
    assert_eq!(root.merge_manifest(11, Some(10)), Ok(None));
}

// obligation: I-fs-22
#[test]
fn a_merge_keeps_the_verified_set_of_verified_inputs_and_leaves_the_others_to_be_read_at_the_next_open()
 {
    let sim = sim_disk();
    let log = ReadLog::new(sim.clone());
    let reads = log.reads();
    merged_domain(&log);
    // the record vouches for the segment merged from verified inputs, and for no other
    let record = VerifiedSet::decode(&read_rel(&sim, VERIFIED_FILE)).expect("a record");
    reads.take();
    let opened = open_ok(log.clone());
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.generation.generation, 10);
    assert_eq!(opened.generation.manifest.len(), 2);
    assert_eq!(opened.generation.sealed.len(), 8, "a merge changes no file");
    assert_eq!(record.segments, vec![opened.generation.manifest[0].digest]);
    // a merge is a generation of its own: the cut of the one it merged
    assert_eq!(opened.generation.cut, 8);
    // the files of the unverified inputs are read at this open, the others are not
    let unverified: Vec<String> = (5..=8).map(|g| sealed(g, &name_of(g))).collect();
    assert_eq!(opened.verified, unverified);
    let seen = reads.take();
    for g in 1..=4u64 {
        assert!(
            !seen.contains_key(&format!("dom/{}", sealed(g, &name_of(g)))),
            "a verified file was read again: {seen:?}"
        );
    }
    for g in 5..=8u64 {
        assert_eq!(
            seen.get(&format!("dom/{}", sealed(g, &name_of(g)))),
            Some(&(1000 + g)),
            "{seen:?}"
        );
    }
    // now everything is verified
    assert!(open_ok(log).verified.is_empty());
}

// obligation: I-fs-26
#[test]
fn the_background_pass_reads_the_manifest_segments_too() {
    let sim = sim_disk();
    let log = ReadLog::new(sim.clone());
    merged_domain(&log);
    let mut node = open_root(log.clone());
    node.current().expect("ready").expect("a generation");
    // a manifest segment rots after the node is ready: every sealed file is intact
    flip(&sim, &format!("dom/{}", sealed(9, MANIFEST_FILE)), 12, 3);
    let mut pass = node.background_pass().expect("pass").expect("a generation");
    let failure = loop {
        match node.pass_step(&mut pass, NOW) {
            Ok(PassProgress::Verified(_)) => {}
            Ok(PassProgress::Complete) => {
                panic!("the pass renewed the record over a damaged manifest segment")
            }
            Err(e) => break e,
        }
    };
    match failure {
        Error::FailedClosed(c) => assert_eq!(c.kind, CorruptKind::Manifest),
        other => panic!("expected the root to fail closed, got {other:?}"),
    }
}

// obligation: I-fs-24
#[test]
fn a_merge_over_the_segment_bound_neither_mixes_verified_and_unverified_nor_exceeds_the_budget() {
    // two verified, two unverified, ... at alternating levels: no four are alike, many pairs are
    let over: Vec<ManifestSegment> = (0..=MAX_MANIFEST_SEGMENTS)
        .map(|i| segment(i as u64 + 1, (i % 2) as u32, 300, i as u8))
        .collect();
    let verified = |digest: &[u8; 32]| (digest[0] / 2).is_multiple_of(2);
    let picked = pick_merge_forced(&over, &verified)
        .expect("a forced merge of neighbours of one status is due");
    let window = &over[picked.clone()];
    assert!(
        window
            .iter()
            .all(|s| verified(&s.digest) == verified(&window[0].digest)),
        "{picked:?} mixes verified and unverified segments"
    );
    assert!(
        window.iter().map(|s| u64::from(s.entries)).sum::<u64>() <= MERGE_BUDGET_ENTRIES,
        "{picked:?} exceeds the merge budget"
    );
}

// obligation: I-fs-22
#[test]
fn bit_rot_behind_a_merged_segment_is_found_by_the_pass_when_verified_and_at_open_when_not() {
    // in a file of the segment merged from verified inputs: the node is ready, the pass finds it
    let sim = sim_disk();
    let log = ReadLog::new(sim.clone());
    merged_domain(&log);
    let damaged = sealed(2, &name_of(2));
    flip(&sim, &format!("dom/{damaged}"), 5, 1);
    let mut node = open_root(log.clone());
    let opened = node
        .current()
        .expect("the node is ready")
        .expect("a generation");
    assert_eq!(opened.verification, Verification::Incremental);
    let mut pass = node.background_pass().expect("pass").expect("a generation");
    let failure = loop {
        match node.pass_step(&mut pass, NOW) {
            Ok(PassProgress::Verified(_)) => {}
            Ok(PassProgress::Complete) => panic!("the pass completed over a damaged file"),
            Err(e) => break e,
        }
    };
    match failure {
        Error::FailedClosed(c) => {
            assert_eq!(c.kind, CorruptKind::SealedDigest);
            assert!(c.detail.contains(&damaged), "{c:?}");
        }
        other => panic!("expected the root to fail closed, got {other:?}"),
    }
    drop(node);

    // in a file of the segment merged from unverified inputs: found at open
    let sim = sim_disk();
    let log = ReadLog::new(sim.clone());
    merged_domain(&log);
    flip(&sim, &format!("dom/{}", sealed(6, &name_of(6))), 5, 1);
    let mut root = open_root(log);
    match root.current() {
        Err(Error::Corrupt(c)) => assert_eq!(c.kind, CorruptKind::SealedDigest),
        other => panic!("expected corruption, got {other:?}"),
    }
}

// obligation: I-fs-22
#[test]
fn damage_to_a_manifest_segment_is_corruption_and_never_an_older_generation() {
    let three = || {
        let disk = sim_disk();
        let mut root = open_root(disk.clone());
        root.current().expect("open");
        for g in 1..=3u64 {
            commit_files(&mut root, g, &files(&[(&name_of(g), 500, g as u8)]), g);
        }
        drop(root);
        disk
    };
    let corrupt = |disk: &Sim, kind: CorruptKind, what: &str| {
        let mut root = open_root(disk.clone());
        match root.current() {
            Err(Error::Corrupt(c)) => assert_eq!(c.kind, kind, "{what}: {c:?}"),
            other => panic!("{what}: expected corruption, got {other:?}"),
        }
        // nothing is served, no older generation takes over, and nothing commits on top of an unvalidated root
        assert_eq!(
            root.commit(4, Some(3), &plain()).unwrap_err(),
            Error::NotOpened,
            "{what}"
        );
    };
    let second = format!("dom/{}", sealed(2, MANIFEST_FILE));

    assert_eq!(open_ok(three()).generation.manifest.len(), 3);

    let disk = three();
    flip(&disk, &second, 12, 3);
    corrupt(&disk, CorruptKind::Manifest, "a flipped bit in a segment");

    let disk = three();
    let len = read_rel(&disk, &sealed(2, MANIFEST_FILE)).len() as u64;
    truncate(&disk, &second, len - 5);
    corrupt(&disk, CorruptKind::Manifest, "a truncated segment");

    let disk = three();
    remove(&disk, &second);
    corrupt(&disk, CorruptKind::ManifestMissing, "a missing segment");

    // a valid segment of another generation in its place: its own checksum holds, the root's digest does not
    let disk = three();
    let other = read_rel(&disk, &sealed(3, MANIFEST_FILE));
    replace_atomically(
        &mut disk.clone(),
        &dom().join(format!("gen-{:020}", 2)),
        MANIFEST_FILE,
        &other,
    )
    .expect("swap the segments");
    corrupt(&disk, CorruptKind::Manifest, "another generation's segment");
}

/// Four commits of one file each (generations 1 to 4), the state the crash sweep of the manifest starts from.
fn four<D: DurableDisk>(disk: D) -> Result<(), String> {
    let mut root = open_gr(disk, DOM).map_err(|e| format!("setup: {e}"))?;
    root.current().map_err(|e| format!("setup: {e}"))?;
    for g in 1..=4u64 {
        publish(
            &mut root,
            g,
            g.checked_sub(1).filter(|p| *p > 0),
            &ops_files(g),
            &Publication { cut: g, ..plain() },
        )
        .map_err(|e| format!("setup: {e}"))?;
    }
    Ok(())
}

fn ops_files(g: u64) -> Files {
    files(&[(&name_of(g), 100 * g as usize, g as u8)])
}

/// The operation generation 5 is: a merge of the four manifest segments, a commit that adds and removes nothing (a cut
/// of a window without rows) and a commit that removes a file.
#[derive(Clone, Copy, Debug)]
enum Next {
    Merge,
    Empty,
    Remove,
}

fn next_op<D: Member, C: CrashPoints>(
    root: &mut GenerationRoot<D, C>,
    op: Next,
) -> Result<(), Error> {
    match op {
        Next::Merge => root
            .merge_manifest(5, Some(4))
            .map(|done| assert!(done.is_some(), "a merge is due after four commits")),
        Next::Empty => root
            .commit(5, Some(4), &Publication { cut: 40, ..plain() })
            .map(drop),
        Next::Remove => root
            .commit(
                5,
                Some(4),
                &Publication {
                    cut: 40,
                    remove: vec![sealed(2, &name_of(2))],
                    ..plain()
                },
            )
            .map(drop),
    }
}

/// What a generation of the sweep must show: its files with their content, its cut and the number of manifest segments
/// its root references.
type OpsState = (BTreeMap<String, Vec<u8>>, u64, usize);

/// What the domain must show at generation `g` after `op`.
fn ops_expected(g: u64, op: Next) -> Result<OpsState, String> {
    let mut out = BTreeMap::new();
    for h in 1..=4u64 {
        out.insert(sealed(h, &name_of(h)), ops_files(h).remove(0).1);
    }
    match (g, op) {
        (4, _) => Ok((out, 4, 4)),
        // a merge changes no file and keeps the cut
        (5, Next::Merge) => Ok((out, 4, 1)),
        (5, Next::Empty) => Ok((out, 40, 4)),
        (5, Next::Remove) => {
            out.remove(&sealed(2, &name_of(2)));
            Ok((out, 40, 5))
        }
        (6, _) => {
            let (mut five, _, segments) = ops_expected(5, op)?;
            five.insert(sealed(6, &name_of(6)), ops_files(6).remove(0).1);
            Ok((five, 60, segments + 1))
        }
        _ => Err(format!("generation {g} is not 4, 5 or 6")),
    }
}

/// What a reopened domain must show: generation 4, 5 or 6 of the plan of `op`, with all its files byte for byte.
fn ops_check(sim: &Sim, op: Next) -> Result<u64, String> {
    let opened = {
        let mut root = open_root(sim.clone());
        root.current()
            .map_err(|e| format!("the reopened domain is not valid: {e}"))?
            .ok_or("the reopened domain has no generation")?
    };
    let g = opened.generation.generation;
    let (want, cut, segments) = ops_expected(g, op)?;
    let got: Vec<&str> = opened
        .generation
        .sealed
        .iter()
        .map(|s| s.path.as_str())
        .collect();
    let want_paths: Vec<&str> = want.keys().map(String::as_str).collect();
    if got != want_paths {
        return Err(format!(
            "generation {g} lists {got:?}, expected {want_paths:?}"
        ));
    }
    for (path, content) in &want {
        let on_disk =
            read_file(&mut sim.clone(), &dom().join(path)).map_err(|e| format!("{path}: {e}"))?;
        if &on_disk != content {
            return Err(format!("{path} of generation {g} has other content"));
        }
    }
    if opened.generation.cut != cut || opened.generation.manifest.len() != segments {
        return Err(format!(
            "generation {g} has cut {} and {} manifest segments, expected {cut} and {segments}",
            opened.generation.cut,
            opened.generation.manifest.len()
        ));
    }
    Ok(g)
}

fn ops_sweep(world: &mut World<()>, op: Next) -> Result<(), String> {
    let seed = world.seed();
    let sector = if world.rng().below(2) == 0 { 512 } else { 4096 };
    let cfg = DiskConfig {
        sector_size: sector,
        ..DiskConfig::default()
    };
    // One dry run decides where the boundaries are and where `current_dir_synced` falls.
    let ctl = Ctl::new();
    let dry = Gate::new(sim_with(cfg.clone(), seed.fork("dry")), &ctl);
    four(dry.clone())?;
    let recorder = Recorder::new(&ctl);
    let mut root = open_gr_crash(dry, &recorder).map_err(|e| format!("dry run: {e}"))?;
    root.current().map_err(|e| e.to_string())?;
    ctl.begin(usize::MAX);
    next_op(&mut root, op).map_err(|e| format!("{op:?}: the dry run failed: {e}"))?;
    drop(root);
    let total = ctl.count();
    let synced_at = recorder.ops_at("current_dir_synced");
    if recorder.names() != GENERATION_POINTS {
        return Err(format!("points hit: {:?}", recorder.names()));
    }

    for k in 0..=total {
        for (i, policy) in [
            CrashPolicy::Lose,
            CrashPolicy::Keep,
            CrashPolicy::Subset,
            CrashPolicy::Subset,
        ]
        .into_iter()
        .enumerate()
        {
            let at = format!("{op:?}: boundary {k} of {total}, policy {policy:?} #{i}");
            let ctl = Ctl::new();
            let sim = sim_with(cfg.clone(), seed.fork(&format!("{op:?}k{k}p{i}")));
            let disk = Gate::new(sim.clone(), &ctl);
            four(disk.clone())?;
            let mut root = open_root(disk);
            root.current().map_err(|e| format!("{at}: {e}"))?;
            ctl.begin(k);
            let result = next_op(&mut root, op);
            drop(root);
            sim.with(|s| s.crash(policy));

            // never an old generation with a new one's manifest, never a partial generation
            let g = ops_check(&sim, op).map_err(|e| format!("{at}: {e}"))?;
            if g != 4 && g != 5 {
                return Err(format!("{at}: generation {g} is live"));
            }
            if k >= synced_at && g != 5 {
                return Err(format!(
                    "{at}: current_dir_synced was observed but generation {g} is live"
                ));
            }
            if k == total && result.is_err() {
                return Err(format!(
                    "{at}: nothing failed but the operation returned {result:?}"
                ));
            }

            // The domain keeps working after the restart: whatever the crash left unpublished is discarded and the
            // operation, or the next commit, goes through.
            let mut root = open_root(sim.clone());
            root.current().map_err(|e| format!("{at}: {e}"))?;
            if g == 4 {
                root.discard(5).map_err(|e| format!("{at}: discard: {e}"))?;
                next_op(&mut root, op)
                    .map_err(|e| format!("{at}: the next operation failed: {e}"))?;
            } else {
                publish(
                    &mut root,
                    6,
                    Some(5),
                    &ops_files(6),
                    &Publication { cut: 60, ..plain() },
                )
                .map_err(|e| format!("{at}: the next commit failed: {e}"))?;
            }
            drop(root);
            let now = ops_check(&sim, op).map_err(|e| format!("{at}: after the next step: {e}"))?;
            if now != if g == 4 { 5 } else { 6 } {
                return Err(format!(
                    "{at}: generation {now} is live after the next step"
                ));
            }
        }
    }
    Ok(())
}

fn manifest_sweep(world: &mut World<()>) -> Result<(), String> {
    for op in [Next::Merge, Next::Empty, Next::Remove] {
        ops_sweep(world, op)?;
    }
    Ok(())
}

// obligation: I-fs-21 kind=sim suite=durablefs-manifest-sim
#[test]
fn a_manifest_merge_a_removal_and_a_window_without_files_are_all_or_nothing_at_every_operation() {
    let suite = Suite::new("durablefs-manifest-sim", manifest_sweep);
    sim::evidence(&suite, 0..16);
}

// obligation: I-fs-21 kind=process-kill suite=durablefs-manifest-kill
#[test]
fn a_manifest_merge_after_a_process_kill_is_the_old_or_the_new_generation_with_all_its_files() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let _serial = common::serial();
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    for point in GENERATION_POINTS {
        let root = scratch(&format!("merge-{point}"));
        let root = root.to_str().expect("a UTF-8 scratch path");
        harness
            .kill_at(&child::scenario(&["merge", root, point]), point)
            .unwrap_or_else(|e| panic!("{point}: {e}"));
        let state = harness
            .run(&child::scenario(&["merge-check", root]))
            .unwrap_or_else(|e| {
                panic!("{point}: the fresh process could not open the domain: {e}")
            });
        // The page cache survives a killed process: CURRENT names the merge generation from the rename on.
        let expected = match point {
            "staged_files_synced" | "staged_dirs_synced" | "manifest_written" | "root_written" => {
                "generation=4 ok"
            }
            _ => "generation=5 ok",
        };
        assert_eq!(state, expected, "after a kill at {point}");
    }
}

/// Random histories of commits (with files added and removed), merges and reopens: after every step the sealed files
/// are those of a model, the root references a bounded number of segments, and the manifest segments agree with each
/// other (a segment that removes what no older segment adds, or adds twice, would fail the open).
fn manifest_model(world: &mut World<()>) -> Result<(), String> {
    let sim = sim_with(DiskConfig::default(), world.seed().fork("model"));
    let mut root = open_root(sim.clone());
    root.current().map_err(|e| e.to_string())?;
    let mut model: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let (mut live, mut counter) = (0u64, 0u64);
    let steps = world.rng().between(40, 90);
    for step in 0..steps {
        match world.rng().below(10) {
            0..=5 => {
                let mut added: Files = Vec::new();
                for _ in 0..world.rng().between(0, 3) {
                    counter += 1;
                    let len = world.rng().between(1, 300) as usize;
                    added.push((format!("f{counter}"), bytes(world.rng(), len)));
                }
                let mut remove = Vec::new();
                for path in model.keys() {
                    if remove.len() < 3 && world.rng().below(5) == 0 {
                        remove.push(path.clone());
                    }
                }
                let n = live + 1;
                publish(
                    &mut root,
                    n,
                    (live > 0).then_some(live),
                    &added,
                    &Publication {
                        cut: n,
                        remove: remove.clone(),
                        ..plain()
                    },
                )
                .map_err(|e| format!("step {step}: commit {n}: {e}"))?;
                live = n;
                for path in &remove {
                    model.remove(path);
                }
                for (name, content) in &added {
                    model.insert(sealed(n, name), Sha256::digest(content).into());
                }
            }
            6..=8 => {
                let merged = root
                    .merge_manifest(live + 1, (live > 0).then_some(live))
                    .map_err(|e| format!("step {step}: merge: {e}"))?;
                if merged.is_some() {
                    live += 1;
                }
            }
            _ => {}
        }
        // the open of the domain again: it validates every segment against the root and against each other
        let Some(opened) = root
            .current()
            .map_err(|e| format!("step {step}: reopen: {e}"))?
        else {
            continue;
        };
        let got: Vec<(String, [u8; 32])> = opened
            .generation
            .sealed
            .iter()
            .map(|s| (s.path.clone(), s.digest))
            .collect();
        let want: Vec<(String, [u8; 32])> = model.iter().map(|(p, d)| (p.clone(), *d)).collect();
        if opened.generation.generation != live || got != want {
            return Err(format!(
                "step {step}: generation {} seals {} files, the model has {} at generation {live}",
                opened.generation.generation,
                got.len(),
                want.len()
            ));
        }
        if opened.generation.manifest.len() > MAX_MANIFEST_SEGMENTS {
            return Err(format!(
                "step {step}: {} manifest segments",
                opened.generation.manifest.len()
            ));
        }
    }
    Ok(())
}

// obligation: I-fs-23 kind=sim suite=durablefs-manifest-model-sim
#[test]
fn a_random_history_of_commits_removals_and_merges_seals_the_files_of_its_model() {
    let suite = Suite::new("durablefs-manifest-model-sim", manifest_model);
    sim::evidence(&suite, 0..16);
}

// ---------------------------------------------------------------------------------------------------------------
// Details that no other test pins down (found by `cargo-mutants`, Task 1.9 Step 4)

// obligation: I-mut-5
#[test]
fn a_full_pass_is_due_every_twenty_four_hours() {
    assert_eq!(FULL_PASS_INTERVAL_MS, 86_400_000);
}

// obligation: I-mut-5
#[test]
fn a_sealed_file_is_read_in_chunks_of_two_hundred_and_fifty_six_kibibytes() {
    let sim = sim_disk();
    let log = ReadLog::new(sim);
    let reads = log.reads();
    let mut root = open_root(log);
    root.current().expect("open");
    let big = files(&[("big", 600_000, 3)]);
    publish(&mut root, 1, None, &big, &plain()).expect("commit");
    let shape = reads.shape();
    let (calls, longest) = shape
        .iter()
        .find(|(path, _)| path.ends_with("/big"))
        .map(|(_, shape)| *shape)
        .expect("the file was read back to be digested");
    // 600000 = 2 * 262144 + 75712
    assert_eq!((calls, longest), (3, 256 * 1024));
}

// obligation: I-mut-5
#[test]
fn the_acknowledgement_removes_unpublished_files_the_disk_lists_not_only_the_marker_ones() {
    let t = files(&[("t", 3000, 4)]);
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    root.current().expect("open");
    // generation 7 was staged by a run that died: its directory holds a file, and a root of it was written
    stage_all(&mut root, 7, &files(&[("x", 100, 9)])).expect("stage 7");
    stage_all(&mut root, 2, &t).expect("stage");
    disk.with(|d| d.fail_next_sync_data(&dom().join(sealed(2, "t"))))
        .expect("arm");
    assert!(root.commit(2, Some(1), &plain()).is_err());
    drop(root);
    disk.with(|d| {
        let file = d
            .create(Path::new(&root_file(7)))
            .expect("a root of generation 7");
        d.write_all_at(file, 0, b"unpublished").expect("write");
        d.sync_data(file).expect("sync");
    });
    // the marker names no number and the burn record of generation 2 is lost: only what the disk lists says what the
    // failed runs left
    disk.with(|d| {
        let file = d.open(&dom().join("UNCERTAIN")).expect("the marker");
        d.set_len(file, 0).expect("truncate");
        d.write_all_at(file, 0, b"a sync failed, no number here\n")
            .expect("write");
        d.sync_data(file).expect("sync");
    });
    remove(&disk, "dom/BURNED-00000000000000000002");
    assert!(exists(&disk, "root-00000000000000000007"));

    let mut fresh = open_root(disk.clone());
    fresh.acknowledge_uncertain().expect("acknowledge");
    for n in [2, 7] {
        assert_eq!(
            disk.list(&dom().join(format!("gen-{n:020}"))),
            Ok(vec![]),
            "the stage of generation {n} survived the acknowledgement"
        );
    }
    assert!(
        !exists(&disk, "root-00000000000000000007"),
        "the root of generation 7 survived the acknowledgement"
    );
    // what is published stays
    fresh.current().expect("open").expect("generation 1");
}

// obligation: I-mut-5
#[test]
fn a_record_that_is_only_its_magic_and_a_format_version_is_foreign_or_empty_not_malformed() {
    let sealed_body = |version: u32| {
        let mut body = b"SPVR".to_vec();
        body.extend_from_slice(&version.to_le_bytes());
        let digest: [u8; 32] = Sha256::digest(&body).into();
        body.extend_from_slice(&digest);
        body
    };
    // the smallest document that has a magic and a version: the version is judged before the fields are missed
    assert_eq!(
        VerifiedSet::decode(&sealed_body(2)),
        Err(FullReason::Foreign)
    );
    assert_eq!(
        VerifiedSet::decode(&sealed_body(1)),
        Err(FullReason::Corrupt),
        "this version has fields the document lacks"
    );
}

// obligation: I-mut-5
#[test]
fn every_error_of_the_generation_root_says_what_failed() {
    use sp_durablefs::Corruption;
    let corruption = || Corruption {
        kind: CorruptKind::Manifest,
        detail: "gen-2/MANIFEST is short".to_owned(),
    };
    let cases: [(Error, &str); 14] = [
        (Error::Disk(DiskError::NotFound), "disk: no such file"),
        (
            Error::Stale { current: Some(3) },
            "the current generation is Some(3)",
        ),
        (
            Error::NotNewer {
                current: 3,
                requested: 2,
            },
            "generation 2 is not newer than 3",
        ),
        (Error::NotOpened, "the current generation was not read yet"),
        (Error::Invalid("a name"), "invalid: a name"),
        (
            Error::PublicationUncertain(DiskError::SyncFailed),
            "the publication is uncertain: sync failed: the covered data is in an unknown state",
        ),
        (
            Error::Uncertain,
            "an earlier publication is uncertain; reopen the domain",
        ),
        (
            Error::Corrupt(corruption()),
            "corrupt (Manifest): gen-2/MANIFEST is short",
        ),
        (
            Error::FailedClosed(corruption()),
            "failed closed (Manifest): gen-2/MANIFEST is short",
        ),
        (
            Error::Owned,
            "the domain is owned by another object or process",
        ),
        (
            Error::Nested,
            "another write domain lies above or below this root (a `DOMAIN` identity file): domains cannot nest or overlap",
        ),
        (Error::Latched, "a sync failed: the domain is latched"),
        (
            Error::NeedsAcknowledgement,
            "the domain is marked uncertain; acknowledge it after a reboot or cache drop",
        ),
        (
            Error::StagedSyncFailed { generation: 4 },
            "a stage of generation 4 failed: the number is burned, use a higher one",
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text, "{error:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The survivors of the second `cargo-mutants` pass over `generation.rs` (Task 1.9 Step 4, ruling R-35)

/// A generation root written by hand, as `docs/storage/format-v1.md` describes it, for the roots the object itself never
/// writes: its domain, its generation and its manifest segments as (generation, level, entries, length, digest).
fn forged_root(
    domain: &str,
    generation: u64,
    segments: &[(u64, u32, u32, u64, [u8; 32])],
) -> Vec<u8> {
    let mut body = b"SPGR".to_vec();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    body.extend_from_slice(domain.as_bytes());
    body.extend_from_slice(&generation.to_le_bytes());
    body.push(0);
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&10u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&(segments.len() as u32).to_le_bytes());
    for (generation, level, entries, len, digest) in segments {
        body.extend_from_slice(&generation.to_le_bytes());
        body.extend_from_slice(&level.to_le_bytes());
        body.extend_from_slice(&entries.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(digest);
    }
    body.extend_from_slice(&0u32.to_le_bytes());
    seal(&body)
}

/// Makes `CURRENT` name generation `generation` and the root file of that generation hold `root` (whatever it says).
fn install_root(disk: &Sim, generation: u64, root: &[u8]) {
    let path = root_file(generation);
    let _ = disk.with(|d| d.remove(Path::new(&path)));
    put(&mut disk.clone(), Path::new(&path), root);
    let digest: [u8; 32] = Sha256::digest(root).into();
    let mut body = b"SPGC".to_vec();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&generation.to_le_bytes());
    body.extend_from_slice(&digest);
    body.extend_from_slice(&(DOM.len() as u32).to_le_bytes());
    body.extend_from_slice(DOM.as_bytes());
    replace_atomically(&mut disk.clone(), dom(), CURRENT_FILE, &seal(&body))
        .expect("write CURRENT");
}

// obligation: I-mut-9
#[test]
fn a_root_of_another_generation_or_domain_or_with_a_misplaced_segment_is_corrupt_as_a_root() {
    let cases: [(&str, u64, Vec<u8>); 5] = [
        ("a root of another generation", 1, forged_root(DOM, 2, &[])),
        ("a root of another domain", 1, forged_root("other", 1, &[])),
        (
            "a segment of generation 0",
            1,
            forged_root(DOM, 1, &[(0, 0, 1, 100, [7; 32])]),
        ),
        (
            "a segment of a later generation",
            1,
            forged_root(DOM, 1, &[(2, 0, 1, 100, [7; 32])]),
        ),
        (
            "two segments of one generation",
            2,
            forged_root(DOM, 2, &[(1, 0, 1, 100, [7; 32]), (1, 0, 1, 100, [8; 32])]),
        ),
    ];
    for (what, generation, root) in cases {
        let disk = sim_disk();
        generation_one(disk.clone());
        install_root(&disk, generation, &root);
        match open(disk) {
            Err(Error::Corrupt(corruption)) => {
                assert_eq!(corruption.kind, CorruptKind::Root, "{what}: {corruption:?}")
            }
            other => panic!("{what}: {other:?}"),
        }
    }
}

// obligation: I-mut-9
#[test]
fn a_verified_record_with_bytes_after_its_last_field_is_corrupt() {
    let record = VerifiedSet {
        domain: DOM.to_owned(),
        root_digest: [1; 32],
        cut: 5,
        full_pass_at_ms: 7,
        segments: vec![[2; 32]],
    };
    let bytes = record.encode();
    assert_eq!(VerifiedSet::decode(&bytes), Ok(record));
    // the checksum is right, the structure is not: a byte follows the last field
    let mut body = bytes[..bytes.len() - 32].to_vec();
    body.push(0);
    assert_eq!(VerifiedSet::decode(&seal(&body)), Err(FullReason::Corrupt));
}

// obligation: I-mut-9
#[test]
fn a_forced_merge_of_a_pair_never_takes_neighbours_of_different_status_whatever_their_size() {
    // no four neighbours of one level, so only pairs are left; the cheapest pair of all is the first, and it mixes a
    // verified segment with an unverified one
    let five: Vec<ManifestSegment> = [(0u32, 1u32), (1, 1), (0, 100), (1, 100), (0, 100)]
        .iter()
        .enumerate()
        .map(|(i, (level, entries))| segment(i as u64 + 1, *level, *entries, i as u8 + 1))
        .collect();
    let only_the_first = |digest: &[u8; 32]| digest[0] == 1;
    assert_eq!(pick_merge_forced(&five, &only_the_first), Some(1..3));
    assert_eq!(pick_merge(&five, &only_the_first), None);
}

// obligation: I-mut-9
#[test]
fn the_next_generation_number_steps_over_the_burned_ones_upwards() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    root.current().expect("open").expect("generation 1");
    assert_eq!(root.next_generation(), Ok(2));
    put(
        &mut disk.clone(),
        Path::new("dom/BURNED-00000000000000000002"),
        b"burned\n",
    );
    assert_eq!(root.next_generation(), Ok(3));
}

// obligation: I-mut-9
#[test]
fn a_merge_of_segments_that_cancel_each_other_leaves_no_segment_behind() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    commit_files(&mut root, 1, &files(&[("f1", 10, 1)]), 1);
    commit_files(&mut root, 2, &files(&[("f2", 10, 2)]), 2);
    for (g, victim) in [(3u64, sealed(1, "f1")), (4, sealed(2, "f2"))] {
        root.commit(
            g,
            Some(g - 1),
            &Publication {
                cut: g,
                remove: vec![victim],
                ..plain()
            },
        )
        .expect("a removal");
    }
    assert_eq!(root.manifest_segments(), 4);
    let merged = root
        .merge_manifest(5, Some(4))
        .expect("merge")
        .expect("a merge is due");
    assert_eq!((merged.generation, merged.segments), (5, 0));
    assert_eq!(root.manifest_segments(), 0);
    assert!(
        !exists(&disk, &sealed(5, MANIFEST_FILE)),
        "a segment without a row was written"
    );
    drop(root);
    let opened = open_ok(disk);
    assert_eq!(opened.generation.manifest, vec![]);
    assert_eq!(opened.generation.sealed, vec![]);
}

// obligation: I-mut-9
#[test]
fn the_live_paths_are_the_root_the_segments_and_the_sealed_files_of_the_live_generation() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.live_paths(), None);
    assert_eq!(root.current(), Ok(None));
    assert_eq!(root.live_paths(), None);
    let first = files(&[("a", 5000, 1), ("b", 3000, 2)]);
    publish(&mut root, 1, None, &first, &plain()).expect("commit");
    let expected = LivePaths {
        generation: 1,
        root: "root-00000000000000000001".to_owned(),
        manifest: vec![sealed(1, MANIFEST_FILE)],
        sealed: vec![sealed(1, "a"), sealed(1, "b")],
    };
    assert_eq!(root.live_paths(), Some(expected.clone()));
    drop(root);
    let mut again = open_root(disk);
    assert_eq!(again.live_paths(), None, "nothing is live before current");
    again.current().expect("open").expect("generation 1");
    assert_eq!(again.live_paths(), Some(expected));
}

// obligation: I-mut-9
#[test]
fn a_mutable_file_is_named_by_one_to_four_thousand_and_ninety_six_bytes() {
    let named = |name: &str| Publication {
        cut: 1,
        mutable: vec![MutableFile {
            name: name.to_owned(),
            incarnation: 1,
            format_version: 1,
            initial_state: vec![],
        }],
        ..plain()
    };
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    for bad in [String::new(), "m".repeat(4097)] {
        let refused = root.commit(1, None, &named(&bad));
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "a name of {} bytes: {refused:?}",
            bad.len()
        );
    }
    root.commit(1, None, &named(&"m".repeat(4096)))
        .expect("4096 bytes is the longest name");
    drop(root);
    let opened = open_ok(disk);
    assert_eq!(opened.generation.mutable[0].name.len(), 4096);
}

// obligation: I-mut-9
#[test]
fn a_flipped_bit_in_a_manifest_segment_is_refused_by_the_roots_length_and_digest() {
    let disk = sim_disk();
    generation_one(disk.clone());
    flip(&disk, &format!("{DOM}/{}", sealed(1, MANIFEST_FILE)), 10, 3);
    match open(disk) {
        Err(Error::Corrupt(corruption)) => {
            assert_eq!(corruption.kind, CorruptKind::Manifest);
            assert!(
                corruption
                    .detail
                    .contains("does not match the length and digest the root records"),
                "{corruption:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// obligation: I-mut-9
#[test]
fn damage_found_in_the_inputs_of_a_merge_fails_the_object_closed() {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    for g in 1..=4u64 {
        commit_files(&mut root, g, &ops_files(g), g);
    }
    flip(&disk, &format!("{DOM}/{}", sealed(2, MANIFEST_FILE)), 10, 3);
    match root.merge_manifest(5, Some(4)) {
        Err(Error::Corrupt(corruption)) => assert_eq!(corruption.kind, CorruptKind::Manifest),
        other => panic!("{other:?}"),
    }
    assert!(
        matches!(root.next_generation(), Err(Error::FailedClosed(_))),
        "the object served on after it found damage"
    );
    assert!(matches!(
        root.stage_file(5, "x", b"x"),
        Err(Error::FailedClosed(_))
    ));
}

/// The domain of four commits on `sim` behind a gate that fails the operation it is told to.
fn merge_world(sim: &Sim, ctl: &Ctl) -> Rooted<Gate<Sim>> {
    let mut root = open_root(Gate::new(sim.clone(), ctl));
    assert_eq!(root.current(), Ok(None));
    for g in 1..=4u64 {
        commit_files(&mut root, g, &ops_files(g), g);
    }
    root
}

// obligation: I-mut-9
#[test]
fn a_merge_whose_disk_call_fails_latches_the_domain_once_whatever_the_call() {
    let ctl = Ctl::new();
    let mut root = merge_world(&sim_disk(), &ctl);
    ctl.begin(usize::MAX);
    root.merge_next(Some(4), false)
        .expect("merge")
        .expect("a merge is due after four commits");
    let calls = ctl.count();
    assert!(calls > 10, "{calls} calls");
    drop(root);
    let mut plain_failures = 0;
    for call in 0..calls {
        let ctl = Ctl::new();
        let sim = sim_disk();
        let mut root = merge_world(&sim, &ctl);
        ctl.begin_failing(call);
        if let Err(error) = root.merge_next(Some(4), false) {
            assert!(
                root.next_generation().is_err(),
                "call {call}: a merge that failed with {error:?} left the domain open"
            );
            if matches!(error, Error::Disk(_)) {
                // the latch of the domain notes the marker once, whichever call failed and however it latched
                let marker = String::from_utf8_lossy(&read_rel(&sim, "UNCERTAIN")).into_owned();
                assert_eq!(
                    marker.matches("a sync failed or a publication").count(),
                    1,
                    "call {call}: {marker}"
                );
            }
            if matches!(
                error,
                Error::Disk(DiskError::ReadFailed | DiskError::ShortWrite { .. })
            ) {
                plain_failures += 1;
            }
        }
    }
    assert!(plain_failures > 0, "no call failed without being a sync");
}

// obligation: I-mut-9
#[test]
fn an_open_that_finds_the_record_valid_for_this_root_and_these_segments_writes_nothing() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let first = open_ok(disk.clone());
    assert_eq!(first.verification, Verification::Full(FullReason::Absent));
    let before = disk.with(|d| Disk::bytes_submitted(d));
    let second = open_ok(disk.clone());
    assert_eq!(second.verification, Verification::Incremental);
    assert!(second.verified.is_empty());
    assert_eq!(
        disk.with(|d| Disk::bytes_submitted(d)),
        before,
        "the record was written again"
    );
}

// obligation: I-mut-9
#[test]
fn an_open_binds_a_record_of_the_parent_root_to_the_live_root() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let first = open_ok(disk.clone());
    // generation 2 adds and removes nothing: its root lists the segments of generation 1
    let mut root = open_root(disk.clone());
    root.current().expect("open").expect("generation 1");
    root.commit(2, Some(1), &Publication { cut: 11, ..plain() })
        .expect("commit");
    drop(root);
    // the commit was interrupted before the record followed it: the record is still the one of generation 1
    write_record(&disk, &record_of(DOM, &first).encode());
    let second = open_ok(disk.clone());
    assert_eq!(second.verification, Verification::Incremental);
    assert_eq!(second.generation.manifest, first.generation.manifest);
    let on_disk = VerifiedSet::decode(&read_rel(&disk, VERIFIED_FILE)).expect("a record");
    assert_eq!(on_disk.root_digest, second.generation.root_digest);
    assert_eq!(on_disk.cut, 11);
}

// obligation: I-mut-9
#[test]
fn a_root_refuses_what_another_member_latched_and_what_an_acknowledgement_left_stale() {
    let disk = sim_disk();
    generation_one(disk.clone());
    let mut root = open_root(disk.clone());
    root.current().expect("open").expect("generation 1");
    // a sync failed on a file of another member of the domain: the root learns it from the shared latch
    let mut other = root.domain().disk();
    other.latch_domain("a sync failed in another member");
    assert_eq!(root.stage_file(2, "t", b"x"), Err(Error::Latched));
    assert_eq!(root.next_generation(), Err(Error::Latched));
    // after the acknowledgement the handle of the root is from before it
    root.domain().acknowledge_uncertain().expect("acknowledge");
    assert!(matches!(
        root.stage_file(2, "t", b"x"),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(root.next_generation(), Err(Error::Invalid(_))));
}
