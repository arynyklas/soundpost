//! Generation roots: an all-or-nothing switch, a compare-and-swap, fail-closed validation, the verified point of
//! controller ruling R-2 (owner decision D15), the single owner (R-13), the store-wide latch (R-14) and recovery
//! (R-15). A `GenerationRoot` owns its disk, so the tests keep a `Shared` handle on the simulated disk to inspect and
//! damage the files and to crash it.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::{Ctl, Gate, ReadLog, Recorder, Rooted, Shared, bytes, child, scratch};
use sha2::{Digest, Sha256};
use sp_durablefs::{
    CorruptKind, CrashPoints, Domain, DurableDisk, Error, FULL_PASS_INTERVAL_MS, FullReason,
    GENERATION_POINTS, GenerationRoot, KillHarness, Member, MutableFile, NoCrash, Opened,
    PassProgress, Publication, VERIFIED_FILE, Verification, VerifiedSet, read_file,
    replace_atomically, sealed_path,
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
        files: opened.generation.sealed.clone(),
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
    keep: Vec<String>,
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
            keep: self.keep.clone(),
        }
    }

    /// Every sealed file that generation `g` must have, by path.
    fn expected(&self, g: u64) -> Result<BTreeMap<String, Vec<u8>>, String> {
        let mut out = BTreeMap::new();
        let first = |out: &mut BTreeMap<String, Vec<u8>>, only: Option<&Vec<String>>| {
            for (name, content) in &self.first {
                let path = sealed(1, name);
                if only.is_none_or(|keep| keep.contains(&path)) {
                    out.insert(path, content.clone());
                }
            }
        };
        match g {
            1 => first(&mut out, None),
            2 => {
                first(&mut out, Some(&self.keep));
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
    let mut keep = Vec::new();
    for (name, _) in &first {
        if world.rng().below(2) == 0 {
            keep.push(sealed(1, name));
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
        keep,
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
            } else {
                publish(&mut root, 3, Some(2), &plan.third, &plan_publication3())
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

fn plan_publication3() -> Publication {
    Publication { cut: 30, ..plain() }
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
            "staged_files_synced" | "staged_dirs_synced" | "root_written" => "generation=1 ok",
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
            "keep of a file that is not sealed in the current generation",
            Publication {
                keep: vec![sealed(1, "nope")],
                ..plain()
            },
        ),
        (
            "keep inside the new generation",
            Publication {
                keep: vec![sealed(2, "t")],
                ..plain()
            },
        ),
        (
            "keep listed twice",
            Publication {
                keep: vec![sealed(1, "a"), sealed(1, "a")],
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
                keep: vec![sealed(1, "a")],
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
        seen.keys().all(|p| !p.contains("gen-")),
        "sealed files were read: {seen:?}"
    );

    // Generation 2 keeps `a` and adds `c`: only `c` is new.
    let mut root = open_root(log.clone());
    root.current().expect("open");
    let c = sealed(2, "c");
    let committed = publish(
        &mut root,
        2,
        Some(1),
        &files(&[("c", 4000, 3)]),
        &Publication {
            keep: vec![a.clone()],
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

    // A file whose digest in the record differs from the root's changed since the verified point: it is read.
    let opened = open_ok(log.clone());
    let mut record = record_of(DOM, &opened);
    record.files[0].digest[0] ^= 1;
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
    record.files[0].digest[0] ^= 1;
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
        keep: vec![sealed(1, "a")],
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
        reads.take().keys().all(|p| !p.contains("gen-")),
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
        &Publication {
            keep: vec![sealed(1, "a"), sealed(1, "b")],
            ..plain()
        },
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
        files: vec![sp_durablefs::SealedFile {
            path: sealed(1, "a"),
            len: 5,
            digest: [4; 32],
        }],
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
    let (staged, dirs, root_written, switched) = {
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
            recorder.ops_at("root_written"),
            recorder.ops_at("current_dir_synced"),
        )
    };
    // (what fails, the operation, whether it is the record update after the switch). Each file written after
    // staging is a temporary file: remove, create, write, sync.
    let variants = [
        ("a staged file sync", staged - 1, false),
        ("the root file sync", dirs + 3, false),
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
    for name in ["", ".", "..", "a/b", "/abs", "sub/"] {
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

/// The bytes the commit of generation `history + 1` (one new sealed file, every earlier file kept) hands to the disk
/// after `history` generations that each added one sealed file.
fn commit_bytes_after(history: u64) -> u64 {
    let disk = sim_disk();
    let mut root = open_root(disk.clone());
    assert_eq!(root.current(), Ok(None));
    let mut kept: Vec<String> = Vec::new();
    for g in 1..=history + 1 {
        let name = format!("f{g}");
        let before = disk.with(|d| Disk::bytes_submitted(d));
        publish(
            &mut root,
            g,
            g.checked_sub(1).filter(|p| *p > 0),
            &files(&[(&name, 300, g as u8)]),
            &Publication {
                cut: g,
                keep: kept.clone(),
                ..plain()
            },
        )
        .expect("commit");
        if g == history + 1 {
            return disk.with(|d| Disk::bytes_submitted(d)) - before;
        }
        kept.push(sealed(g, &name));
    }
    unreachable!("the loop returns at the last generation")
}

// obligation: I-fs-20
#[test]
fn the_bytes_of_a_commit_do_not_grow_with_the_number_of_sealed_files_behind_it() {
    let few = commit_bytes_after(8);
    let many = commit_bytes_after(160);
    eprintln!("bytes of a commit of one new file: after 8 sealed files {few}, after 160 {many}");
    assert!(
        (many as f64) / (few as f64) < 1.25,
        "the bytes of a commit grew with the sealed history: {few} versus {many}"
    );
}
