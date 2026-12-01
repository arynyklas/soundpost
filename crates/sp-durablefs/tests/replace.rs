//! `replace_atomically`: the old content or the new content, never a torn file.

mod common;

use std::path::Path;

use common::{Ctl, Gate, Recorder, SyncLog, bytes, child, scratch};
use sp_durablefs::{
    BLOCK_LIMIT, DurableDisk, KillHarness, REPLACE_POINTS, ReplaceError, read_file,
    replace_atomically, replace_atomically_with,
};
use sp_sim::sim;
use sp_sim::{CrashPolicy, DiskConfig, DiskError, Rng, SimDisk, Suite, World};

const DIR: &str = "d";
const FILE: &str = "d/f";

/// What a read of the target finds: the bytes, or `None` for no file.
fn read_target<D: DurableDisk>(disk: &mut D) -> Result<Option<Vec<u8>>, String> {
    match read_file(disk, Path::new(FILE)) {
        Ok(content) => Ok(Some(content)),
        Err(DiskError::NotFound) => Ok(None),
        Err(e) => Err(format!("cannot read the target: {e}")),
    }
}

struct Scenario {
    cfg: DiskConfig,
    old: Option<Vec<u8>>,
    new: Vec<u8>,
}

/// A seeded scenario: sector size, an old content spanning several sectors or no file at all, a new content.
fn scenario(world: &mut World<()>) -> Scenario {
    let sector = if world.rng().below(2) == 0 { 512 } else { 4096 };
    let has_old = world.rng().below(4) != 0;
    let old_len = world.rng().between(1, 3 * sector as u64) as usize;
    let new_len = world.rng().between(0, 3 * sector as u64) as usize;
    let old = has_old.then(|| bytes(world.rng(), old_len));
    let new = bytes(world.rng(), new_len);
    Scenario {
        cfg: DiskConfig {
            sector_size: sector,
            ..DiskConfig::default()
        },
        old,
        new,
    }
}

fn prepare<D: DurableDisk>(disk: &mut D, old: Option<&Vec<u8>>) -> Result<(), String> {
    if let Some(old) = old {
        replace_atomically(disk, Path::new(DIR), "f", old).map_err(|e| format!("setup: {e}"))?;
    }
    Ok(())
}

const POLICIES: [CrashPolicy; 4] = [
    CrashPolicy::Lose,
    CrashPolicy::Keep,
    CrashPolicy::Subset,
    CrashPolicy::Subset,
];

/// A crash at every operation boundary of one replace, under every crash policy.
fn crash_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let Scenario { cfg, old, new } = scenario(world);

    // A dry run: how many operations one replace issues, and after how many of them `dir_synced` was reached.
    let ctl = Ctl::new();
    let mut dry = Gate::new(SimDisk::standalone(cfg.clone(), seed.fork("dry")), &ctl);
    prepare(&mut dry, old.as_ref())?;
    ctl.begin(usize::MAX);
    let recorder = Recorder::new(&ctl);
    replace_atomically_with(&mut dry, &recorder, Path::new(DIR), "f", &new)
        .map_err(|e| format!("the dry run failed: {e}"))?;
    let total = ctl.count();
    let synced_at = recorder.ops_at("dir_synced");
    if recorder.names() != REPLACE_POINTS {
        return Err(format!("points hit: {:?}", recorder.names()));
    }
    if synced_at != total {
        return Err(format!(
            "dir_synced after {synced_at} of {total} operations"
        ));
    }

    for k in 0..=total {
        for (i, policy) in POLICIES.into_iter().enumerate() {
            let at = format!("boundary {k} of {total}, policy {policy:?} #{i}");
            let ctl = Ctl::new();
            let mut disk = Gate::new(
                SimDisk::standalone(cfg.clone(), seed.fork(&format!("k{k}p{i}"))),
                &ctl,
            );
            prepare(&mut disk, old.as_ref())?;
            ctl.begin(k);
            let result = replace_atomically(&mut disk, Path::new(DIR), "f", &new);
            let mut sim = disk.into_inner();
            sim.crash(policy);
            let got = read_target(&mut sim)?;
            let is_old = got == old;
            let is_new = got.as_ref() == Some(&new);
            if !is_old && !is_new {
                return Err(format!(
                    "{at}: the target is neither the old nor the new content ({:?} bytes)",
                    got.as_ref().map(Vec::len)
                ));
            }
            if k >= synced_at && !is_new {
                return Err(format!(
                    "{at}: dir_synced was observed but the old content came back"
                ));
            }
            if k == total && result.is_err() {
                return Err(format!(
                    "{at}: nothing failed but replace returned {result:?}"
                ));
            }
            // The next replace after the restart works, whatever the crash left behind (a stale temporary file).
            let again = bytes(&mut seed.fork(&at).rng(), 700);
            replace_atomically(&mut sim, Path::new(DIR), "f", &again)
                .map_err(|e| format!("{at}: a replace after the restart failed: {e}"))?;
            if read_target(&mut sim)? != Some(again) {
                return Err(format!(
                    "{at}: the replace after the restart was not applied"
                ));
            }
        }
    }
    Ok(())
}

// obligation: I-fs-1 kind=sim suite=durablefs-replace-sim
#[test]
fn replace_atomically_leaves_old_or_new_never_torn() {
    let suite = Suite::new("durablefs-replace-sim", crash_sweep);
    sim::evidence(&suite, 0..64);
}

/// A failing operation, at every position: the error says whether the old content is certain.
fn failure_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let Scenario { cfg, old, new } = scenario(world);

    let ctl = Ctl::new();
    let mut dry = Gate::new(SimDisk::standalone(cfg.clone(), seed.fork("dry")), &ctl);
    prepare(&mut dry, old.as_ref())?;
    ctl.begin(usize::MAX);
    let recorder = Recorder::new(&ctl);
    replace_atomically_with(&mut dry, &recorder, Path::new(DIR), "f", &new)
        .map_err(|e| format!("the dry run failed: {e}"))?;
    let total = ctl.count();
    // From the rename on, a failure is uncertain: an I/O error from `rename` is not covered by the guarantee that a
    // failed rename leaves the destination alone.
    let rename_at = recorder.ops_at("renamed") - 1;

    for k in 0..total {
        for (i, policy) in POLICIES.into_iter().enumerate() {
            let at = format!("failing operation {k} of {total}, policy {policy:?} #{i}");
            let ctl = Ctl::new();
            let mut disk = Gate::new(
                SimDisk::standalone(cfg.clone(), seed.fork(&format!("f{k}p{i}"))),
                &ctl,
            );
            prepare(&mut disk, old.as_ref())?;
            ctl.begin_failing(k);
            let result = replace_atomically(&mut disk, Path::new(DIR), "f", &new);
            let mut sim = disk.into_inner();
            // Before any crash the process still sees the old content unless the rename happened.
            sim.crash(policy);
            let got = read_target(&mut sim)?;
            match result {
                Ok(()) => return Err(format!("{at}: the failed operation was not reported")),
                // The rename and the directory syncs that follow it.
                Err(ReplaceError::Uncertain(_)) => {
                    if k < rename_at {
                        return Err(format!("{at}: uncertain before the rename was issued"));
                    }
                    if got != old && got.as_ref() != Some(&new) {
                        return Err(format!(
                            "{at}: neither old nor new after an uncertain replace"
                        ));
                    }
                }
                Err(ReplaceError::Unchanged(_)) => {
                    if k >= rename_at {
                        return Err(format!("{at}: unchanged was reported after the rename"));
                    }
                    if got != old {
                        return Err(format!(
                            "{at}: unchanged was reported but the target changed"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

// obligation: I-fs-1 kind=sim suite=durablefs-replace-sim
#[test]
fn replace_atomically_reports_whether_the_old_content_is_certain() {
    let suite = Suite::new("durablefs-replace-sim", failure_sweep);
    sim::evidence(&suite, 0..64);
}

// obligation: I-fs-1 kind=process-kill suite=durablefs-replace-kill
#[test]
fn replace_atomically_after_a_process_kill_leaves_old_or_new_never_torn() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    for point in REPLACE_POINTS {
        let root = scratch(&format!("replace-{point}"));
        let root = root.to_str().expect("a UTF-8 scratch path");
        harness
            .kill_at(&child::scenario(&["replace", root, point]), point)
            .unwrap_or_else(|e| panic!("{point}: {e}"));
        let state = harness
            .run(&child::scenario(&["replace-check", root]))
            .unwrap_or_else(|e| panic!("{point}: the fresh process failed: {e}"));
        assert!(
            state == "old" || state == "new",
            "{point}: the target is {state:?}, not old or new"
        );
        // The page cache survives a killed process: what was renamed is there, what was not is not.
        let expected = match point {
            "temp_written" | "temp_synced" => "old",
            _ => "new",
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

// A crash child whose parent died (a test run killed on a timeout) must not stay blocked for good: found by a child
// of a timed-out `cargo-mutants` run that was still there an hour later (Task 1.9 Step 4).
// obligation: I-mut-5
#[test]
fn a_crash_child_that_nobody_kills_ends_itself_after_its_limit() {
    // the parent has the limit the child waits for the point to be reached in: the child outlives the wait
    assert!(BLOCK_LIMIT > std::time::Duration::from_secs(60));
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    let started = std::time::Instant::now();
    let error = harness
        .run(&child::scenario(&["blocked", "300"]))
        .expect_err("a blocked child reports no result");
    assert!(error.to_string().contains("124"), "{error}");
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
}

// obligation: I-fs-9
#[test]
fn a_replace_into_a_new_directory_syncs_every_directory_entry_up_to_the_root() {
    let mut disk = SyncLog::new(SimDisk::standalone(DiskConfig::default(), sp_sim::Seed(3)));
    replace_atomically(&mut disk, Path::new("a/b/c"), "f", b"x").expect("replace");
    // The target's directory, then the entry of each directory below its parent, up to the root of the disk.
    assert_eq!(disk.take_dirs(), ["a/b/c", "a/b", "a", ""]);
    replace_atomically(&mut disk, Path::new("d"), "f", b"y").expect("replace");
    assert_eq!(disk.take_dirs(), ["d", ""]);
    replace_atomically(&mut disk, Path::new(""), "f", b"z").expect("replace in the root");
    assert_eq!(disk.take_dirs(), [""]);
}

#[test]
#[ignore = "driver for pkg2_review_kill_harness_records_kill_evidence_under_build_digest"]
fn kill_evidence_driver() {
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    for point in REPLACE_POINTS {
        let root = scratch(&format!("kill-evidence-driver-{point}"));
        let root = root.to_str().expect("a UTF-8 scratch path");
        harness
            .kill_at(&child::scenario(&["replace", root, point]), point)
            .unwrap_or_else(|e| panic!("{point}: {e}"));
    }
}

#[test]
fn pkg2_review_kill_harness_records_kill_evidence_under_build_digest() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let exe = std::env::current_exe().expect("test binary");
    let evidence = scratch("kill-evidence").join("evidence.txt");
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let out = std::process::Command::new(&exe)
        .args([
            "--exact",
            "--ignored",
            "kill_evidence_driver",
            "--nocapture",
        ])
        .env("SP_SIM_EVIDENCE", &evidence)
        .env("SP_BUILD_DIGEST", digest)
        .output()
        .expect("run process-kill child test");
    assert!(
        out.status.success(),
        "child test failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let recorded = std::fs::read_to_string(&evidence).expect("read kill evidence");
    for point in REPLACE_POINTS {
        let line = format!("kill=1 point={point} digest={digest}");
        assert!(
            recorded.lines().any(|l| l == line),
            "expected `{line}` in:\n{recorded}"
        );
    }

    // Without SP_BUILD_DIGEST, KillHarness must write `digest=unbound` (matching sp-sim).
    let unbound_evidence = scratch("kill-evidence-unbound").join("evidence.txt");
    let out = std::process::Command::new(&exe)
        .args(["--exact", "--ignored", "kill_evidence_driver"])
        .env("SP_SIM_EVIDENCE", &unbound_evidence)
        .env_remove("SP_BUILD_DIGEST")
        .output()
        .expect("run unbound process-kill child test");
    assert!(out.status.success());
    let recorded = std::fs::read_to_string(&unbound_evidence).expect("read unbound evidence");
    for point in REPLACE_POINTS {
        let line = format!("kill=1 point={point} digest=unbound");
        assert!(
            recorded.lines().any(|l| l == line),
            "expected `{line}` in:\n{recorded}"
        );
    }
}
