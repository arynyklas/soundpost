//! Generation roots: an all-or-nothing switch, a compare-and-swap, fail-closed validation and the verified point of
//! controller ruling R-2 (owner decision D15).

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

use common::{Gate, ReadLog, Recorder, bytes, child, scratch, try_put};
use sha2::{Digest, Sha256};
use sp_durablefs::{
    CorruptKind, CrashPoints, DurableDisk, Error, FULL_PASS_INTERVAL_MS, FullReason,
    GENERATION_POINTS, GenerationRoot, KillHarness, MutableFile, Opened, PassProgress, Publication,
    VERIFIED_FILE, Verification, VerifiedSet, read_file, replace_atomically, sealed_path,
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

fn sealed(n: u64, name: &str) -> String {
    sealed_path(n, name)
}

fn stage_files<D: DurableDisk, C: CrashPoints>(
    disk: &mut D,
    root: &GenerationRoot<C>,
    n: u64,
    files: &Files,
) -> Result<(), DiskError> {
    for (name, content) in files {
        try_put(disk, &root.stage(n).join(name), content)?;
    }
    Ok(())
}

fn publish<D: DurableDisk, C: CrashPoints>(
    disk: &mut D,
    root: &mut GenerationRoot<C>,
    n: u64,
    expected: Option<u64>,
    files: &Files,
    publication: &Publication,
) -> Result<sp_durablefs::Committed, Error> {
    stage_files(disk, root, n, files).map_err(Error::Disk)?;
    root.commit(disk, n, expected, publication)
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

fn read_rel<D: DurableDisk>(disk: &mut D, rel: &str) -> Vec<u8> {
    read_file(disk, &dom().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn plain() -> Publication {
    Publication::default()
}

fn open<D: DurableDisk>(disk: &mut D) -> Result<Option<Opened>, Error> {
    GenerationRoot::new(DOM, DOM).current(disk)
}

fn open_ok<D: DurableDisk>(disk: &mut D) -> Opened {
    open(disk)
        .expect("open the domain")
        .expect("a live generation")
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

fn write_record<D: DurableDisk>(disk: &mut D, bytes: &[u8]) {
    replace_atomically(disk, dom(), VERIFIED_FILE, bytes).expect("write the record");
}

fn root_file(n: u64) -> String {
    format!("{DOM}/root-{n:020}")
}

fn sim_disk() -> SimDisk {
    SimDisk::standalone(DiskConfig::default(), sp_sim::Seed(1))
}

/// Generation 1 with sealed files `a` (5000 bytes) and `b` (3000 bytes), committed on a fresh domain.
fn generation_one<D: DurableDisk>(disk: &mut D) {
    let mut root = GenerationRoot::new(DOM, DOM);
    assert_eq!(root.current(disk), Ok(None));
    let first = files(&[("a", 5000, 1), ("b", 3000, 2)]);
    publish(
        disk,
        &mut root,
        1,
        None,
        &first,
        &Publication { cut: 10, ..plain() },
    )
    .expect("commit generation 1");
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
fn check_reopened(sim: &mut SimDisk, plan: &Plan) -> Result<u64, String> {
    let mut root = GenerationRoot::new(DOM, DOM);
    let opened = root
        .current(sim)
        .map_err(|e| format!("the reopened domain is not valid: {e}"))?
        .ok_or("the reopened domain has no generation")?;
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
        let on_disk = read_file(sim, &dom().join(path)).map_err(|e| format!("{path}: {e}"))?;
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
fn plan_one<D: DurableDisk>(disk: &mut D, plan: &Plan) -> Result<(), String> {
    let mut root = GenerationRoot::new(DOM, DOM);
    root.current(disk).map_err(|e| format!("setup: {e}"))?;
    publish(
        disk,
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
    let counter = Rc::new(Cell::new(0));
    let mut dry = Gate::new(
        SimDisk::standalone(cfg.clone(), seed.fork("dry")),
        counter.clone(),
    );
    plan_one(&mut dry, &plan)?;
    let recorder = Recorder::new(counter.clone());
    let mut root = GenerationRoot::with_crash(DOM, DOM, &recorder);
    root.current(&mut dry).map_err(|e| e.to_string())?;
    dry.begin(usize::MAX);
    publish(
        &mut dry,
        &mut root,
        2,
        Some(1),
        &plan.second,
        &plan.publication2(),
    )
    .map_err(|e| format!("the dry run failed: {e}"))?;
    let total = counter.get();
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
            let sim = SimDisk::standalone(cfg.clone(), seed.fork(&format!("k{k}p{i}")));
            let mut disk = Gate::new(sim, counter.clone());
            plan_one(&mut disk, &plan)?;
            let mut root = GenerationRoot::new(DOM, DOM);
            root.current(&mut disk).map_err(|e| format!("{at}: {e}"))?;
            disk.begin(k);
            let result = publish(
                &mut disk,
                &mut root,
                2,
                Some(1),
                &plan.second,
                &plan.publication2(),
            );
            let mut sim = disk.into_inner();
            sim.crash(policy);

            let g = check_reopened(&mut sim, &plan).map_err(|e| format!("{at}: {e}"))?;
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
            let mut root = GenerationRoot::new(DOM, DOM);
            root.current(&mut sim).map_err(|e| format!("{at}: {e}"))?;
            let next = if g == 1 {
                root.discard(&mut sim, 2)
                    .map_err(|e| format!("{at}: discard: {e}"))?;
                publish(
                    &mut sim,
                    &mut root,
                    2,
                    Some(1),
                    &plan.second,
                    &plan.publication2(),
                )
            } else {
                publish(
                    &mut sim,
                    &mut root,
                    3,
                    Some(2),
                    &plan.third,
                    &plan_publication3(),
                )
            };
            next.map_err(|e| format!("{at}: the next commit failed: {e}"))?;
            let now = check_reopened(&mut sim, &plan)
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
// Compare-and-swap, uncertainty

// obligation: I-fs-4
#[test]
fn a_commit_is_a_compare_and_swap_on_the_expected_current_generation() {
    let mut disk = sim_disk();
    generation_one(&mut disk);
    let mut root = GenerationRoot::new(DOM, DOM);
    root.current(&mut disk).expect("open");
    let current_before = read_rel(&mut disk, "CURRENT");

    let second = files(&[("t", 2000, 3)]);
    // Expecting no generation, or the wrong one, is refused and changes nothing.
    for expected in [None, Some(0), Some(2)] {
        let err = publish(&mut disk, &mut root, 2, expected, &second, &plain()).expect_err("stale");
        assert_eq!(
            err,
            Error::Stale { current: Some(1) },
            "expected {expected:?}"
        );
        assert_eq!(read_rel(&mut disk, "CURRENT"), current_before);
        assert!(
            read_file(&mut disk, Path::new(&root_file(2))).is_err(),
            "a refused commit must not write the root"
        );
        root.discard(&mut disk, 2)
            .expect("discard what the refused attempt staged");
    }
    // A generation that is not newer is refused.
    for n in [0, 1] {
        let err =
            publish(&mut disk, &mut root, n, Some(1), &second, &plain()).expect_err("not newer");
        assert!(
            matches!(err, Error::NotNewer { current: 1, .. } | Error::Invalid(_)),
            "{err:?}"
        );
        assert_eq!(read_rel(&mut disk, "CURRENT"), current_before);
    }
    assert_eq!(open_ok(&mut disk).generation.generation, 1);

    // The right expectation commits, and the committer's own view moves on.
    root.discard(&mut disk, 2).expect("discard");
    let committed = publish(&mut disk, &mut root, 2, Some(1), &second, &plain()).expect("commit 2");
    assert_eq!(committed.generation, 2);
    assert_eq!(open_ok(&mut disk).generation.generation, 2);
    let err = publish(
        &mut disk,
        &mut root,
        3,
        Some(1),
        &files(&[("u", 10, 1)]),
        &plain(),
    )
    .expect_err("stale");
    assert_eq!(err, Error::Stale { current: Some(2) });
}

// obligation: I-fs-4
#[test]
fn a_second_committer_with_an_outdated_view_cannot_commit() {
    let mut disk = sim_disk();
    generation_one(&mut disk);
    let mut first = GenerationRoot::new(DOM, DOM);
    let mut second = GenerationRoot::new(DOM, DOM);
    first.current(&mut disk).expect("open");
    second.current(&mut disk).expect("open");

    publish(
        &mut disk,
        &mut first,
        2,
        Some(1),
        &files(&[("t", 100, 1)]),
        &plain(),
    )
    .expect("commit 2");
    // `second` still believes generation 1 is current; the compare-and-swap reads the disk, not the belief.
    let err = publish(
        &mut disk,
        &mut second,
        2,
        Some(1),
        &files(&[("x", 100, 9)]),
        &plain(),
    )
    .expect_err("outdated");
    assert_eq!(err, Error::Stale { current: Some(2) });
    assert_eq!(open_ok(&mut disk).generation.generation, 2);
    let t = sealed(2, "t");
    assert!(
        open_ok(&mut disk)
            .generation
            .sealed
            .iter()
            .any(|s| s.path == t)
    );
}

// obligation: I-fs-8
#[test]
fn an_invalid_publication_is_refused_and_changes_nothing() {
    let mut disk = sim_disk();
    generation_one(&mut disk);
    let mut root = GenerationRoot::new(DOM, DOM);
    // Before the current generation is read nothing can be compared with it.
    let err = root
        .commit(&mut disk, 2, Some(1), &plain())
        .expect_err("not opened");
    assert_eq!(err, Error::NotOpened);
    root.current(&mut disk).expect("open");
    let before = read_rel(&mut disk, "CURRENT");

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
        let err = publish(
            &mut disk,
            &mut root,
            2,
            Some(1),
            &files(&[("t", 10, 1)]),
            publication,
        )
        .expect_err(what);
        assert!(matches!(err, Error::Invalid(_)), "{what}: {err:?}");
        assert_eq!(read_rel(&mut disk, "CURRENT"), before, "{what}");
        assert!(
            read_file(&mut disk, Path::new(&root_file(2))).is_err(),
            "{what}: root written"
        );
        root.discard(&mut disk, 2).expect("discard");
    }
    // `discard` refuses a generation that is live or older.
    for n in [0, 1] {
        assert!(root.discard(&mut disk, n).is_err(), "discard({n})");
    }
    assert_eq!(open_ok(&mut disk).generation.generation, 1);
    assert_eq!(read_rel(&mut disk, &sealed(1, "a")).len(), 5000);
}

/// How many operations a commit of generation 2 issues before the `CURRENT` replacement is issued, and its position.
fn current_replace_position() -> usize {
    let counter = Rc::new(Cell::new(0));
    let mut disk = Gate::new(sim_disk(), counter.clone());
    generation_one(&mut disk);
    let recorder = Recorder::new(counter.clone());
    let mut root = GenerationRoot::with_crash(DOM, DOM, &recorder);
    root.current(&mut disk).expect("open");
    disk.begin(usize::MAX);
    publish(
        &mut disk,
        &mut root,
        2,
        Some(1),
        &files(&[("t", 3000, 4)]),
        &plain(),
    )
    .expect("commit");
    recorder.ops_at("current_replaced")
}

// obligation: I-fs-5, I-fs-13
#[test]
fn a_publication_whose_outcome_is_uncertain_fails_closed_until_reopen_decides() {
    let at = current_replace_position();
    // The rename of CURRENT is either on the medium or not: the marker's own directory sync can even make it durable,
    // so after any crash the live generation is 1 or 2. What is not optional is the acknowledgement.
    for policy in [CrashPolicy::Lose, CrashPolicy::Keep] {
        let counter = Rc::new(Cell::new(0));
        let mut disk = Gate::new(sim_disk(), counter.clone());
        generation_one(&mut disk);
        let mut root = GenerationRoot::new(DOM, DOM);
        root.current(&mut disk).expect("open");
        // The operation right after the rename is the directory sync: it fails.
        disk.begin_failing(at);
        let err = publish(
            &mut disk,
            &mut root,
            2,
            Some(1),
            &files(&[("t", 3000, 4)]),
            &plain(),
        )
        .expect_err("the directory sync fails");
        assert_eq!(
            err,
            Error::PublicationUncertain(DiskError::SyncFailed),
            "{policy:?}"
        );

        // Fail closed: every call is refused, although the disk works again.
        let more = files(&[("u", 10, 5)]);
        stage_files(&mut disk, &root, 3, &more).expect("stage");
        assert_eq!(
            root.commit(&mut disk, 3, Some(1), &plain()).unwrap_err(),
            Error::Uncertain
        );
        assert_eq!(
            root.commit(&mut disk, 3, Some(2), &plain()).unwrap_err(),
            Error::Uncertain
        );
        assert_eq!(root.current(&mut disk).unwrap_err(), Error::Uncertain);
        assert_eq!(root.discard(&mut disk, 3).unwrap_err(), Error::Uncertain);
        assert_eq!(root.background_pass().unwrap_err(), Error::Uncertain);

        // A restart decides nothing by itself: the failure left a marker, and the domain is not served until the
        // operator acknowledges that the host was rebooted (R-15). Acknowledging forces full verification.
        let mut sim = disk.into_inner();
        sim.crash(policy);
        let mut reopened = GenerationRoot::new(DOM, DOM);
        assert_eq!(
            reopened.current(&mut sim),
            Err(Error::NeedsAcknowledgement),
            "{policy:?}"
        );
        reopened
            .acknowledge_uncertain(&mut sim)
            .expect("acknowledge");
        let opened = reopened
            .current(&mut sim)
            .expect("reopen")
            .expect("a generation");
        let live = opened.generation.generation;
        assert!(live == 1 || live == 2, "{policy:?}: generation {live}");
        assert_eq!(opened.verification, Verification::Full(FullReason::Absent));
        // ... and the domain is usable again.
        let next = live + 1;
        if live == 1 {
            reopened.discard(&mut sim, 2).expect("discard");
        }
        publish(
            &mut sim,
            &mut reopened,
            next,
            Some(live),
            &files(&[("v", 50, 6)]),
            &plain(),
        )
        .expect("the next commit");
        assert_eq!(open_ok(&mut sim).generation.generation, next);
    }
}

// obligation: I-fs-12, I-fs-13
#[test]
fn a_sync_failure_on_any_file_latches_the_whole_domain() {
    let t = files(&[("t", 3000, 4)]);
    let counter = Rc::new(Cell::new(0));
    // Where the operations of one commit of generation 2 fall (staging included), from a dry run.
    let (staged, dirs, root_written, switched) = {
        let mut disk = Gate::new(sim_disk(), counter.clone());
        generation_one(&mut disk);
        open_ok(&mut disk);
        let recorder = Recorder::new(counter.clone());
        let mut root = GenerationRoot::with_crash(DOM, DOM, &recorder);
        root.current(&mut disk).expect("open");
        disk.begin(usize::MAX);
        publish(&mut disk, &mut root, 2, Some(1), &t, &plain()).expect("commit");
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
        let mut disk = Gate::new(sim_disk(), counter.clone());
        generation_one(&mut disk);
        open_ok(&mut disk);
        let mut root = GenerationRoot::new(DOM, DOM);
        root.current(&mut disk).expect("open");
        disk.begin_failing(at);
        let result = publish(&mut disk, &mut root, 2, Some(1), &t, &plain());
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
        // although the disk behaves again.
        let next = files(&[("u", 10, 5)]);
        stage_files(&mut disk, &root, 5, &next).expect("stage");
        assert_eq!(
            root.commit(&mut disk, 5, Some(live), &plain()),
            Err(Error::Latched),
            "{what}"
        );
        assert_eq!(root.current(&mut disk), Err(Error::Latched), "{what}");
        assert_eq!(root.discard(&mut disk, 9), Err(Error::Latched), "{what}");
        assert_eq!(
            root.background_pass().unwrap_err(),
            Error::Latched,
            "{what}"
        );
        // The failure left its marker; another object is refused until the operator acknowledges, which forces a
        // full verification and clears the marker.
        assert!(
            read_file(&mut disk, &dom().join("UNCERTAIN")).is_ok(),
            "{what}"
        );
        let mut sim = disk.into_inner();
        let mut other = GenerationRoot::new(DOM, DOM);
        assert_eq!(
            other.current(&mut sim),
            Err(Error::NeedsAcknowledgement),
            "{what}"
        );
        other.acknowledge_uncertain(&mut sim).expect("acknowledge");
        let opened = other
            .current(&mut sim)
            .expect("open")
            .expect("a generation");
        assert_eq!(opened.generation.generation, live, "{what}");
        assert_eq!(
            opened.verification,
            Verification::Full(FullReason::Absent),
            "{what}"
        );
        assert!(
            read_file(&mut sim, &dom().join("UNCERTAIN")).is_err(),
            "{what}"
        );
    }

    // The record sync of `current` itself (a domain with no record yet) latches too.
    let mut disk = Gate::new(sim_disk(), counter.clone());
    generation_one(&mut disk);
    let mut root = GenerationRoot::new(DOM, DOM);
    disk.begin_failing(3);
    assert_eq!(
        root.current(&mut disk),
        Err(Error::Disk(DiskError::SyncFailed))
    );
    assert_eq!(root.current(&mut disk), Err(Error::Latched));
    assert_eq!(
        root.commit(&mut disk, 2, Some(1), &plain()),
        Err(Error::Latched)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Validation

// obligation: I-fs-3
#[test]
fn a_generation_root_that_fails_validation_is_corrupt_and_never_replaced_by_an_older_one() {
    // Two generations; generation 1 stays perfectly valid on disk, so a fallback to it would succeed.
    let two = || {
        let mut disk = sim_disk();
        generation_one(&mut disk);
        let mut root = GenerationRoot::new(DOM, DOM);
        root.current(&mut disk).expect("open");
        publish(
            &mut disk,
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
        disk
    };
    let corrupt = |disk: &mut SimDisk, kind: CorruptKind, what: &str| {
        let mut root = GenerationRoot::new(DOM, DOM);
        match root.current(disk) {
            Err(Error::Corrupt(c)) => assert_eq!(c.kind, kind, "{what}: {c:?}"),
            other => panic!("{what}: expected corruption, got {other:?}"),
        }
        // Nothing is served and nothing can be committed on top of an unvalidated root.
        assert_eq!(
            root.commit(disk, 3, Some(2), &plain()).unwrap_err(),
            Error::NotOpened,
            "{what}"
        );
    };

    let mut disk = two();
    assert_eq!(open_ok(&mut disk).generation.generation, 2);

    let mut disk = two();
    disk.flip_bit(Path::new("dom/CURRENT"), 8, 0).expect("flip");
    corrupt(&mut disk, CorruptKind::Current, "a flipped bit in CURRENT");

    let mut disk = two();
    let current = read_rel(&mut disk, "CURRENT");
    let file = disk.open(Path::new("dom/CURRENT")).expect("open");
    disk.set_len(file, current.len() as u64 - 5)
        .expect("truncate");
    corrupt(&mut disk, CorruptKind::Current, "a truncated CURRENT");

    let mut disk = two();
    disk.flip_bit(Path::new(&root_file(2)), 20, 3)
        .expect("flip");
    corrupt(&mut disk, CorruptKind::Root, "a flipped bit in the root");

    let mut disk = two();
    disk.remove(Path::new(&root_file(2))).expect("remove");
    corrupt(&mut disk, CorruptKind::RootMissing, "a missing root");

    // A root that is valid but belongs to another domain is not this domain's.
    let mut disk = two();
    let mut foreign = GenerationRoot::new(DOM, "other");
    assert!(matches!(foreign.current(&mut disk), Err(Error::Corrupt(_))));

    // Sealed files written since the verified point are verified at open: damage is found there.
    let mut disk = two();
    disk.flip_bit(Path::new(&format!("dom/{}", sealed(2, "t"))), 100, 1)
        .expect("flip");
    corrupt(
        &mut disk,
        CorruptKind::SealedDigest,
        "a flipped byte in a new sealed file",
    );

    let mut disk = two();
    disk.remove(Path::new(&format!("dom/{}", sealed(2, "t"))))
        .expect("remove");
    corrupt(
        &mut disk,
        CorruptKind::SealedMissing,
        "a missing sealed file",
    );

    let mut disk = two();
    let file = disk
        .open(Path::new(&format!("dom/{}", sealed(2, "t"))))
        .expect("open");
    disk.set_len(file, 10).expect("truncate");
    corrupt(
        &mut disk,
        CorruptKind::SealedLength,
        "a truncated sealed file",
    );

    // A failed read is not corruption, and it is not an empty domain either: the open fails and serves nothing.
    let mut disk = two();
    disk.fail_next_read(Path::new("dom/CURRENT")).expect("arm");
    let mut root = GenerationRoot::new(DOM, DOM);
    assert_eq!(
        root.current(&mut disk).unwrap_err(),
        Error::Disk(DiskError::ReadFailed)
    );

    // No CURRENT at all is a domain that never published.
    let mut empty = sim_disk();
    assert_eq!(open(&mut empty), Ok(None));
}

// ---------------------------------------------------------------------------------------------------------------
// The verified point (R-2)

// obligation: O15-1, I-fs-3
#[test]
fn open_verifies_only_files_written_or_changed_since_the_verified_point() {
    let mut disk = ReadLog::new(sim_disk());
    generation_one(&mut disk);
    let (a, b) = (sealed(1, "a"), sealed(1, "b"));
    disk.take_reads();

    // No record yet: everything is verified once.
    let opened = open_ok(&mut disk);
    assert_eq!(opened.verification, Verification::Full(FullReason::Absent));
    assert_eq!(opened.verified, vec![a.clone(), b.clone()]);
    let reads = disk.take_reads();
    assert_eq!(reads.get(&format!("dom/{a}")), Some(&5000), "{reads:?}");
    assert_eq!(reads.get(&format!("dom/{b}")), Some(&3000), "{reads:?}");

    // The record now covers both files: opening again reads no sealed byte.
    let opened = open_ok(&mut disk);
    assert_eq!(opened.verification, Verification::Incremental);
    assert!(opened.verified.is_empty(), "{:?}", opened.verified);
    let reads = disk.take_reads();
    assert!(
        reads.keys().all(|p| !p.contains("gen-")),
        "sealed files were read: {reads:?}"
    );

    // Generation 2 keeps `a` and adds `c`: only `c` is new.
    let mut root = GenerationRoot::new(DOM, DOM);
    root.current(&mut disk).expect("open");
    let c = sealed(2, "c");
    let committed = publish(
        &mut disk,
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
    disk.take_reads();
    let opened = open_ok(&mut disk);
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.verified, vec![c.clone()]);
    let reads = disk.take_reads();
    assert_eq!(reads.get(&format!("dom/{c}")), Some(&4000), "{reads:?}");
    assert!(
        !reads.contains_key(&format!("dom/{a}")),
        "a verified file was read again: {reads:?}"
    );

    // Now everything is verified; nothing is read.
    assert!(open_ok(&mut disk).verified.is_empty());
    disk.take_reads();

    // A file whose digest in the record differs from the root's changed since the verified point: it is read.
    let opened = open_ok(&mut disk);
    let mut record = record_of(DOM, &opened);
    record.files[0].digest[0] ^= 1;
    write_record(&mut disk, &record.encode());
    disk.take_reads();
    let opened = open_ok(&mut disk);
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.verified, vec![a.clone()]);
    let reads = disk.take_reads();
    assert_eq!(reads.get(&format!("dom/{a}")), Some(&5000), "{reads:?}");
    assert!(!reads.contains_key(&format!("dom/{c}")), "{reads:?}");

    // ... and a changed file that really differs from the root's digest is corrupt, found at open.
    let mut record = record_of(DOM, &open_ok(&mut disk));
    record.files[0].digest[0] ^= 1;
    write_record(&mut disk, &record.encode());
    disk.inner()
        .flip_bit(Path::new(&format!("dom/{a}")), 7, 2)
        .expect("flip");
    let mut root = GenerationRoot::new(DOM, DOM);
    match root.current(&mut disk) {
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
        let counter = Rc::new(Cell::new(0));
        let mut dry = Gate::new(sim_disk(), counter.clone());
        generation_one(&mut dry);
        open_ok(&mut dry);
        let recorder = Recorder::new(counter.clone());
        let mut root = GenerationRoot::with_crash(DOM, DOM, &recorder);
        root.current(&mut dry).expect("open");
        dry.begin(usize::MAX);
        publish(&mut dry, &mut root, 2, Some(1), &second, &carry).expect("commit");
        recorder.ops_at("current_dir_synced")
    };

    // The commit publishes; the record update that follows fails, so the record stays bound to generation 1's root.
    let counter = Rc::new(Cell::new(0));
    let mut gated = Gate::new(sim_disk(), counter);
    generation_one(&mut gated);
    open_ok(&mut gated);
    let mut root = GenerationRoot::new(DOM, DOM);
    root.current(&mut gated).expect("open");
    gated.begin_failing(after);
    let committed = publish(&mut gated, &mut root, 2, Some(1), &second, &carry)
        .expect("the generation is published");
    assert!(
        committed.record_error.is_some(),
        "the record update was made to fail"
    );

    let mut log = ReadLog::new(gated.into_inner());
    let opened = open_ok(&mut log);
    // The record is bound to the parent root: it is trusted for the file that carried over, the new one is read.
    assert_eq!(opened.verification, Verification::Incremental);
    assert_eq!(opened.verified, vec![sealed(2, "c")]);
    let reads = log.take_reads();
    assert!(
        !reads.contains_key(&format!("dom/{}", sealed(1, "a"))),
        "{reads:?}"
    );
}

// obligation: O15-1
#[test]
fn a_missing_unreadable_or_foreign_verified_set_record_forces_full_verification() {
    let all = vec![sealed(1, "a"), sealed(1, "b")];
    let baseline = || {
        let mut disk = ReadLog::new(sim_disk());
        generation_one(&mut disk);
        assert_eq!(
            open_ok(&mut disk).verification,
            Verification::Full(FullReason::Absent)
        );
        assert_eq!(open_ok(&mut disk).verification, Verification::Incremental);
        disk.take_reads();
        disk
    };
    let expect_full = |disk: &mut ReadLog<SimDisk>, reason: FullReason, what: &str| {
        let opened = open_ok(disk);
        assert_eq!(opened.verification, Verification::Full(reason), "{what}");
        assert_eq!(
            opened.verified, all,
            "{what}: every sealed file is verified"
        );
        let reads = disk.take_reads();
        assert_eq!(
            reads.get(&format!("dom/{}", all[0])),
            Some(&5000),
            "{what}: {reads:?}"
        );
        assert_eq!(
            reads.get(&format!("dom/{}", all[1])),
            Some(&3000),
            "{what}: {reads:?}"
        );
        // The record is repaired by the full verification: the next open is incremental again.
        assert_eq!(
            open_ok(disk).verification,
            Verification::Incremental,
            "{what}"
        );
        disk.take_reads();
    };
    let record_path = format!("dom/{VERIFIED_FILE}");

    let mut disk = baseline();
    disk.inner()
        .remove(Path::new(&record_path))
        .expect("remove");
    expect_full(&mut disk, FullReason::Absent, "missing");

    let mut disk = baseline();
    disk.inner()
        .fail_next_read(Path::new(&record_path))
        .expect("arm");
    expect_full(&mut disk, FullReason::Unreadable, "unreadable");

    let mut disk = baseline();
    disk.inner()
        .flip_bit(Path::new(&record_path), 12, 4)
        .expect("flip");
    expect_full(&mut disk, FullReason::Corrupt, "a flipped bit");

    let mut disk = baseline();
    let file = disk.inner().open(Path::new(&record_path)).expect("open");
    disk.inner().set_len(file, 20).expect("truncate");
    expect_full(&mut disk, FullReason::Corrupt, "truncated");

    // A record with a valid checksum can still be foreign.
    let good = record_of(DOM, &open_ok(&mut baseline()));
    let rechecksum = |mut body: Vec<u8>| {
        body.truncate(body.len() - 32);
        let digest: [u8; 32] = Sha256::digest(&body).into();
        body.extend_from_slice(&digest);
        body
    };

    let mut disk = baseline();
    let mut other_format = good.encode();
    other_format[4] ^= 0x7f; // the format version
    write_record(&mut disk, &rechecksum(other_format));
    expect_full(&mut disk, FullReason::Foreign, "a foreign format version");

    let mut disk = baseline();
    let other_domain = VerifiedSet {
        domain: "other".to_owned(),
        ..good.clone()
    };
    write_record(&mut disk, &other_domain.encode());
    expect_full(&mut disk, FullReason::Foreign, "a record of another domain");

    let mut disk = baseline();
    let other_root = VerifiedSet {
        root_digest: [7; 32],
        ..good.clone()
    };
    write_record(&mut disk, &other_root.encode());
    expect_full(
        &mut disk,
        FullReason::Foreign,
        "a record bound to another root",
    );
}

// obligation: O15-2, O15-3
#[test]
fn a_flipped_byte_in_an_old_verified_segment_is_found_by_the_background_pass_after_the_node_is_ready()
 {
    let mut sim = sim_disk();
    let mut root = GenerationRoot::new(DOM, DOM);
    assert_eq!(root.current(&mut sim), Ok(None));
    let segments = files(&[
        ("seg-1", 6000, 1),
        ("seg-2", 7000, 2),
        ("seg-3", 2000, 3),
        ("snap", 500, 4),
    ]);
    publish(
        &mut sim,
        &mut root,
        1,
        None,
        &segments,
        &Publication { cut: 5, ..plain() },
    )
    .expect("commit");
    // The first open verifies everything and records the verified point.
    assert_eq!(
        open_ok(&mut sim).verification,
        Verification::Full(FullReason::Absent)
    );

    // Cold restart; then media damage inside the verified set (it outlives the restart).
    sim.crash(CrashPolicy::Lose);
    sim.flip_bit(Path::new(&format!("dom/{}", sealed(1, "seg-2"))), 3333, 5)
        .expect("flip");

    let mut log = ReadLog::new(sim);
    let mut node = GenerationRoot::new(DOM, DOM);
    // The node becomes ready: the damaged file is covered by the verified point and is not read at open.
    let opened = node
        .current(&mut log)
        .expect("the node is ready")
        .expect("a generation");
    assert_eq!(opened.verification, Verification::Incremental);
    assert!(opened.verified.is_empty());
    assert!(
        log.take_reads().keys().all(|p| !p.contains("gen-")),
        "open read sealed content"
    );

    // A pass is due at every startup, even though a previous pass completed long ago.
    assert!(node.pass_due(NOW));
    let mut pass = node.background_pass().expect("pass").expect("a generation");
    let mut verified = Vec::new();
    let failure = loop {
        match node.pass_step(&mut log, &mut pass, NOW) {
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
    let reads = log.take_reads();
    assert_eq!(
        reads.get(&format!("dom/{}", sealed(1, "seg-1"))),
        Some(&6000),
        "{reads:?}"
    );
    assert!(
        !reads.contains_key(&format!("dom/{}", sealed(1, "seg-3"))),
        "the pass went on: {reads:?}"
    );

    // Fail-stop: the store refuses service from then on.
    assert!(matches!(
        node.current(&mut log),
        Err(Error::FailedClosed(_))
    ));
    let next = files(&[("n", 10, 1)]);
    assert!(matches!(
        publish(&mut log, &mut node, 2, Some(1), &next, &plain()),
        Err(Error::FailedClosed(_))
    ));
    assert!(matches!(
        node.background_pass(),
        Err(Error::FailedClosed(_))
    ));
    let mut again = pass;
    assert!(matches!(
        node.pass_step(&mut log, &mut again, NOW),
        Err(Error::FailedClosed(_))
    ));

    // And a restart cannot hide it from the next pass either: the record still vouches for the file, the pass finds it.
    let mut restarted = GenerationRoot::new(DOM, DOM);
    restarted.current(&mut log).expect("ready again");
    let mut pass = restarted
        .background_pass()
        .expect("pass")
        .expect("a generation");
    let mut steps = 0;
    let found = loop {
        steps += 1;
        match restarted.pass_step(&mut log, &mut pass, NOW) {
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
    let mut log = ReadLog::new(sim_disk());
    generation_one(&mut log);
    open_ok(&mut log);
    log.take_reads();

    let mut node = GenerationRoot::new(DOM, DOM);
    let opened = node.current(&mut log).expect("open").expect("generation");
    assert!(
        opened.verified.is_empty(),
        "the verified point covers both files"
    );
    assert!(node.pass_due(NOW), "a pass is due at startup");
    let mut pass = node.background_pass().expect("pass").expect("generation");
    let mut seen = Vec::new();
    while let PassProgress::Verified(path) = node
        .pass_step(&mut log, &mut pass, NOW)
        .expect("a healthy pass")
    {
        seen.push(path);
    }
    assert_eq!(seen, vec![sealed(1, "a"), sealed(1, "b")]);
    let reads = log.take_reads();
    assert_eq!(
        reads.get(&format!("dom/{}", sealed(1, "a"))),
        Some(&5000),
        "{reads:?}"
    );
    assert_eq!(
        reads.get(&format!("dom/{}", sealed(1, "b"))),
        Some(&3000),
        "{reads:?}"
    );

    // Done: the next pass is due a day later.
    assert!(!node.pass_due(NOW));
    assert!(!node.pass_due(NOW + FULL_PASS_INTERVAL_MS - 1));
    assert!(node.pass_due(NOW + FULL_PASS_INTERVAL_MS));

    // A restart owes a pass again, whatever the record says about the last one.
    let mut restarted = GenerationRoot::new(DOM, DOM);
    restarted.current(&mut log).expect("open");
    assert!(restarted.pass_due(NOW + 1));
    assert!(restarted.pass_due(NOW + FULL_PASS_INTERVAL_MS));
    let mut pass = restarted
        .background_pass()
        .expect("pass")
        .expect("generation");
    while restarted
        .pass_step(&mut log, &mut pass, NOW + 1)
        .expect("pass")
        != PassProgress::Complete
    {}
    assert!(!restarted.pass_due(NOW + 2));
    // The record carries the time of the last full pass across the next commit.
    let committed = publish(
        &mut log,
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

// obligation: I-fs-12
#[test]
fn a_staged_generation_whose_sync_failed_can_never_be_committed() {
    // A failure the disk itself latches (the simulator latches the inode): the staged files are never certified,
    // not by this object, and not by another one after the operator's acknowledgement.
    let t = files(&[("t", 3000, 4)]);
    let mut sim = sim_disk();
    generation_one(&mut sim);
    let mut root = GenerationRoot::new(DOM, DOM);
    root.current(&mut sim).expect("open");
    stage_files(&mut sim, &root, 2, &t).expect("stage");
    sim.fail_next_sync_data(&dom().join(sealed(2, "t")))
        .expect("arm");
    assert_eq!(
        root.commit(&mut sim, 2, Some(1), &plain()),
        Err(Error::Disk(DiskError::SyncFailed))
    );
    assert_eq!(
        root.commit(&mut sim, 2, Some(1), &plain()),
        Err(Error::Latched)
    );
    let mut other = GenerationRoot::new(DOM, DOM);
    assert_eq!(other.current(&mut sim), Err(Error::NeedsAcknowledgement));
    other.acknowledge_uncertain(&mut sim).expect("acknowledge");
    other.current(&mut sim).expect("open");
    let refused = other.commit(&mut sim, 2, Some(1), &plain());
    assert_eq!(refused, Err(Error::Disk(DiskError::Latched)));
    assert!(!read_rel(&mut sim, "CURRENT").is_empty());
}

// obligation: I-fs-8
#[test]
fn only_plain_file_names_can_be_staged() {
    let mut disk = sim_disk();
    let root = GenerationRoot::new(DOM, DOM);
    for name in ["", ".", "..", "a/b", "/abs", "sub/"] {
        let refused = root.stage_file(&mut disk, 1, name, b"x");
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{name:?}: {refused:?}"
        );
    }
    assert_eq!(disk.list(&root.stage(1)), Ok(vec![]), "nothing was created");
    root.stage_file(&mut disk, 1, "seg", b"data")
        .expect("a plain name");
    assert_eq!(disk.list(&root.stage(1)), Ok(vec!["seg".to_owned()]));
}
