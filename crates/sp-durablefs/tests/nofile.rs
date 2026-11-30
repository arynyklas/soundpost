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
