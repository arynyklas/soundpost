//! Row `O110-18` (ruling R-34): running out of descriptors is a resource failure, never a lost disk. A child process with
//! a low descriptor limit opens files until the system refuses; the error is the typed `Exhausted`, which callers answer
//! as a retryable unavailable and never as damage.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

use sp_durablefs::LinuxDisk;
use sp_sim::Disk;

const CHILD: &str = "SP_NOFILE_CHILD";

// obligation: O110-18 kind=production
#[test]
fn running_out_of_descriptors_is_exhausted_not_a_lost_disk() {
    let exe = std::env::current_exe().expect("this test binary");
    let output = Command::new("sh")
        .args([
            "-c",
            "ulimit -n 64; exec \"$0\" --exact child_opens_files_until_refused --nocapture --test-threads 1",
        ])
        .arg(&exe)
        .env(CHILD, "1")
        .output()
        .expect("sh");
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The body of the child (a no-op in the ordinary run).
#[test]
fn child_opens_files_until_refused() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let root: PathBuf = std::env::temp_dir().join(format!("sp-nofile-{}", std::process::id()));
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    let path = std::path::Path::new("f");
    let first = disk.create(path).expect("a file");
    let mut held = vec![first];
    let error = loop {
        match disk.open(path) {
            Ok(file) => held.push(file),
            Err(e) => break e,
        }
        assert!(held.len() < 10_000, "the limit never applied");
    };
    drop(held);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(format!("{error:?}"), "Exhausted");
}

// ---- ensure_descriptors (ruling R-34, Task 1.9): the raise is made in process, by `setrlimit`. ----

use sp_durablefs::{NofileError, ensure_descriptors};

/// `(soft, hard)` of `RLIMIT_NOFILE` of this process (`u64::MAX`: unlimited).
fn limits_of_this_process() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/self/limits").expect("limits");
    let line = text
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .expect("a line");
    let mut numbers = line.split_whitespace().skip(3);
    let mut next = || numbers.next().expect("a limit").parse().unwrap_or(u64::MAX);
    (next(), next())
}

/// Runs the test `name` of this binary in a child whose limits `ulimit_args` lower, with `PATH` empty: a raise that
/// depends on an external program (the `prlimit(1)` of the first R-34 fix) cannot happen there.
fn in_child_without_path(ulimit_args: &str, name: &str) -> std::process::Output {
    let exe = std::env::current_exe().expect("this test binary");
    Command::new("/bin/sh")
        .args([
            "-c",
            &format!(
                "ulimit {ulimit_args}; exec \"$0\" --exact {name} --nocapture --test-threads 1"
            ),
        ])
        .arg(&exe)
        .env(CHILD, "1")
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

// obligation: O110-18 kind=production
#[test]
fn a_lowered_soft_limit_is_raised_in_process_to_what_is_needed() {
    must_pass(in_child_without_path(
        "-S -n 128",
        "child_raises_the_soft_limit",
    ));
}

#[test]
fn child_raises_the_soft_limit() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let (soft, hard) = limits_of_this_process();
    assert_eq!(soft, 128);
    assert!(hard > 1_000, "the parent's hard limit is {hard}");
    ensure_descriptors(1_000).expect("the soft limit is raised");
    let (soft, after_hard) = limits_of_this_process();
    assert_eq!(soft, 1_000, "up to what is needed, not further");
    assert_eq!(after_hard, hard, "the hard limit is not touched");
    // A limit that is high enough is left alone.
    ensure_descriptors(500).expect("already enough");
    assert_eq!(limits_of_this_process().0, 1_000);
    // And the raised limit is real: more descriptors than the old soft limit open.
    let root: PathBuf =
        std::env::temp_dir().join(format!("sp-nofile-raise-{}", std::process::id()));
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    let path = std::path::Path::new("f");
    let mut held = vec![disk.create(path).expect("a file")];
    for _ in 0..300 {
        held.push(disk.open(path).expect("a handle above the old soft limit"));
    }
    drop(held);
    let _ = std::fs::remove_dir_all(&root);
}

// obligation: O110-18 kind=production
#[test]
fn a_lowered_hard_limit_below_the_need_is_refused_with_the_numbers() {
    must_pass(in_child_without_path(
        "-n 128",
        "child_refuses_below_the_hard_limit",
    ));
}

#[test]
fn child_refuses_below_the_hard_limit() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    assert_eq!(limits_of_this_process(), (128, 128));
    let refused = ensure_descriptors(1_000).expect_err("the hard limit is below the need");
    assert_eq!(
        refused,
        NofileError::Below {
            needed: 1_000,
            soft: 128,
            hard: 128
        }
    );
    assert_eq!(limits_of_this_process(), (128, 128), "nothing was changed");
}
