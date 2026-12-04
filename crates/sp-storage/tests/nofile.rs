//! Row `O110-18` (ruling R-34): the engine knows how many descriptors it may need (groups x (sealed + WAL read handles +
//! the files of a write domain) + headroom), raises the soft limit up to the hard limit when it is below that, and
//! refuses to open, with the typed `unsupported`, when the hard limit is below it. Each case runs in a child process whose
//! limit the test lowers (`ulimit`), because a limit cannot be changed back.

#![cfg(target_os = "linux")]

mod erase_support;
mod group_support;
mod read_support;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};

use erase_support::{DEAD, KEEP, fs_files, marked, project_tenant, read_bodies, scan};
use group_support::{Tenant, applied, batch, clock, ctx, limits, slot};
use read_support::{admin, project_id};
use sp_durablefs::LinuxDisk;
use sp_model::{Code, Fault, Outcome, RouteSlot};
use sp_storage::deny::DeletePredicate;
use sp_storage::engine::{Engine, EngineConfig, Limits, Readiness, SystemClock};
use sp_storage::erase_guard::NoGuard;
use sp_storage::scan::ReadLimits;
use sp_storage::store::SharedCrash;

const CHILD: &str = "SP_NOFILE_CHILD";

fn in_child(limit: &str, name: &str) -> std::process::Output {
    let exe = std::env::current_exe().expect("this test binary");
    Command::new("/bin/sh")
        .args([
            "-c",
            &format!("ulimit {limit}; exec \"$0\" --exact {name} --nocapture --test-threads 1"),
        ])
        .arg(&exe)
        .env(CHILD, "1")
        // No program is found by name: the raise of the soft limit is made by the process itself.
        .env("PATH", "")
        .output()
        .expect("/bin/sh")
}

fn must_pass(output: std::process::Output) {
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn config(root: &std::path::Path) -> EngineConfig<LinuxDisk> {
    let root = root.to_path_buf();
    EngineConfig {
        dir: "data".to_owned(),
        disks: Box::new(move |_| LinuxDisk::new(&root).expect("a disk")),
        clock: Arc::new(SystemClock),
        slots: (0..64)
            .map(|s| RouteSlot::new(s).expect("a slot below 64"))
            .collect(),
        limits: Limits::default(),
        incarnation: 1,
        crash: SharedCrash::none(),
        reads: ReadLimits::default(),
        erase_guard: Arc::new(NoGuard),
        on_reply: None,
    }
}

fn scratch(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("sp-nofile-{tag}-{}", std::process::id()))
}

/// `Max open files` of this process: `(soft, hard)`.
fn limits_of_this_process() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/self/limits").expect("limits");
    let line = text
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .expect("a line");
    let mut numbers = line.split_whitespace().skip(3);
    let mut next = || {
        let word = numbers.next().expect("a limit");
        word.parse().unwrap_or(u64::MAX)
    };
    (next(), next())
}

// obligation: O110-18 kind=production
#[test]
fn a_hard_limit_below_the_ceiling_refuses_to_open_unsupported() {
    must_pass(in_child("-n 256", "child_refuses"));
}

#[test]
fn child_refuses() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let root = scratch("refuse");
    let refused = Engine::open(config(&root)).err().expect("a refusal");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(refused.code(), Code::Unsupported, "{refused}");
    assert!(!refused.retryable());
}

// obligation: O110-18 kind=production
#[test]
fn a_soft_limit_below_the_ceiling_is_raised_to_what_the_hard_limit_allows() {
    must_pass(in_child("-S -n 256", "child_raises"));
}

#[test]
fn child_raises() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    assert_eq!(limits_of_this_process().0, 256);
    let root = scratch("raise");
    let engine = Engine::open(config(&root)).unwrap_or_else(|e| panic!("open: {e}"));
    let (soft, hard) = limits_of_this_process();
    engine.close().expect("closed");
    let _ = std::fs::remove_dir_all(&root);
    assert!(soft >= 64 * 32 + 512, "the soft limit is {soft}");
    assert!(soft <= hard);
}

// ---- a process that really runs out of descriptors (ruling R-34, completed) ----

const S: u16 = 30;
/// The descriptors a child leaves free to the code under test, from none up to this many.
const MOST_FREE: usize = 40;

/// A configuration of slot 30 whose disks are made now, while descriptors are plentiful (`LinuxDisk::new` opens the
/// directories above its root): the open asks for two (the descriptor ceiling's and the domain's).
fn starved_config(root: &Path, incarnation: u64) -> EngineConfig<LinuxDisk> {
    let disks = Mutex::new(vec![
        LinuxDisk::new(root).expect("a disk"),
        LinuxDisk::new(root).expect("a disk"),
    ]);
    EngineConfig {
        dir: "data".to_owned(),
        disks: Box::new(move |_| {
            disks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop()
                .expect("two disks per open")
        }),
        // the batches carry their admission time (a fixed instant): their retention is judged against a clock that stands there
        clock: clock(),
        slots: vec![slot(S)],
        limits: limits(),
        incarnation,
        crash: SharedCrash::none(),
        reads: ReadLimits::default(),
        erase_guard: Arc::new(NoGuard),
        on_reply: None,
    }
}

/// Opens files until the system refuses, then gives `free` descriptors back: the process has exactly that many left.
fn starve(free: usize) -> Vec<File> {
    let mut held = Vec::new();
    while let Ok(file) = File::open("/dev/null") {
        held.push(file);
    }
    held.truncate(held.len().saturating_sub(free));
    held
}

fn tenants() -> (Tenant, Tenant) {
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    (t, dead)
}

fn put<X>(engine: &Engine<X>, t: &Tenant, no: u64, marker: &[u8], time_ns: i64)
where
    X: sp_durablefs::DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let record = marked(t, slot(S), marker, no as usize, time_ns);
    applied(engine.append(&ctx(), &t.scope(), &batch(t, slot(S), no, no, vec![record])));
}

/// A domain on real files with a sealed segment and entries above it, the dead project's rows included; the engine is
/// returned open.
fn populate(root: &Path, incarnation: u64) -> Arc<Engine<LinuxDisk>> {
    let (t, dead) = tenants();
    let engine =
        Engine::open(starved_config(root, incarnation)).unwrap_or_else(|e| panic!("open: {e}"));
    put(&engine, &dead, 1, DEAD, 10);
    put(&engine, &dead, 2, DEAD, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    put(&engine, &dead, 3, DEAD, 30);
    put(&engine, &t, 4, KEEP, 40);
    engine
}

fn assert_retryable(fault: &Fault, what: &str) {
    assert_ne!(fault.code(), Code::Corrupt, "{what}: {fault:?}");
    assert!(
        fault.code() == Code::Unavailable && fault.retryable(),
        "{what}: not a retryable refusal: {fault:?}"
    );
}

// obligation: O110-18 kind=production
#[test]
fn a_process_out_of_descriptors_opens_nothing_corrupt_and_latches_nothing() {
    must_pass(in_child("-n 1024", "child_starved_open"));
}

#[test]
fn child_starved_open() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let root = scratch("starved-open");
    let (t, _) = tenants();
    populate(&root, 1).close().expect("closed");
    let mut refused = 0;
    for free in 0..=MOST_FREE {
        let config = starved_config(&root, 2 + free as u64);
        let held = starve(free);
        let opened = Engine::open(config);
        drop(held);
        match opened {
            Ok(engine) => engine.close().expect("closed"),
            Err(fault) => {
                refused += 1;
                assert_retryable(&fault, &format!("open with {free} descriptors free"));
            }
        }
    }
    // once the pressure is gone the domain opens, serves its data and was never latched
    let engine = Engine::open(starved_config(&root, 100)).unwrap_or_else(|e| panic!("open: {e}"));
    assert_eq!(engine.readiness(), Readiness::Ready);
    let rows = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the rows");
    assert_eq!(rows.len(), 1);
    engine.close().expect("closed");
    let _ = std::fs::remove_dir_all(&root);
    assert!(refused > 0, "no open ever ran out of descriptors");
}

// obligation: O110-18 kind=production
#[test]
fn a_process_out_of_descriptors_erases_and_cuts_nothing_corrupt_and_latches_nothing() {
    must_pass(in_child("-n 1024", "child_starved_erase"));
}

#[test]
fn child_starved_erase() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let (t, dead) = tenants();
    let mut refused = 0;
    for free in 0..=MOST_FREE {
        let root = scratch(&format!("starved-erase-{free}"));
        let engine = populate(&root, 1);
        let denied = engine.deny(
            &ctx(),
            &admin(&t, 1),
            &[DeletePredicate::Project {
                project: dead.project,
            }],
        );
        assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
        // a cut and an erasure, each with `free` descriptors left to it
        put(&engine, &t, 5, KEEP, 50);
        let held = starve(free);
        let cut = engine.cut_now(&ctx(), slot(S));
        let erased = engine.erase(&ctx(), &admin(&t, 1), &NoGuard);
        drop(held);
        for (what, result) in [("cut", cut.map(|_| ())), ("erasure", erased.map(|_| ()))] {
            if let Err(fault) = result {
                refused += 1;
                assert_retryable(&fault, &format!("{what} with {free} descriptors free"));
            }
        }
        // a refusal left the engine serving; the same operations succeed once the descriptors are back
        assert_eq!(engine.readiness(), Readiness::Ready, "{free} free");
        engine.cut_now(&ctx(), slot(S)).expect("the cut");
        engine
            .erase(&ctx(), &admin(&t, 1), &NoGuard)
            .expect("the erasure");
        let found = scan(&fs_files(&root), DEAD);
        assert!(
            found.nowhere(),
            "{free} free: erased bytes survive: {found:?}"
        );
        assert!(
            !read_bodies(&engine, &t, i64::MIN, i64::MAX)
                .expect("rows")
                .is_empty()
        );
        engine.close().expect("closed");
        let _ = std::fs::remove_dir_all(&root);
    }
    assert!(refused > 0, "no cut or erasure ever ran out of descriptors");
}
