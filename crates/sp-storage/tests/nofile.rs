//! Row `O110-18` (ruling R-34): the engine knows how many descriptors it may need (groups x (sealed + WAL read handles +
//! the files of a write domain) + headroom), raises the soft limit up to the hard limit when it is below that, and
//! refuses to open, with the typed `unsupported`, when the hard limit is below it. Each case runs in a child process whose
//! limit the test lowers (`ulimit`), because a limit cannot be changed back.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use sp_durablefs::LinuxDisk;
use sp_model::{Code, RouteSlot};
use sp_storage::engine::{Engine, EngineConfig, Limits, SystemClock};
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
