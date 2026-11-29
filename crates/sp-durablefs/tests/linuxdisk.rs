//! `LinuxDisk` over a real file system: the `sp_sim::Disk` contract, a real sync failure, preallocation.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use common::{put, scratch};
use sp_durablefs::{
    DurableDisk, GenerationRoot, LinuxDisk, Publication, read_file, replace_atomically, sealed_path,
};
use sp_sim::{Disk, DiskError};

fn p(path: &str) -> &Path {
    Path::new(path)
}

// obligation: I-fs-6
#[test]
fn linux_disk_implements_the_disk_contract_over_a_real_file_system() {
    let root = scratch("contract");
    let mut disk = LinuxDisk::new(&root).expect("a disk");

    // create makes the missing parent directories, refuses an existing name, and starts empty.
    let f = disk.create(p("a/b/f")).expect("create");
    assert_eq!(disk.create(p("a/b/f")), Err(DiskError::AlreadyExists));
    assert_eq!(disk.len(f), Ok(0));
    assert_eq!(disk.open(p("a/b/missing")), Err(DiskError::NotFound));

    // A write beyond the end zero-fills the gap; reads see exactly what was written.
    disk.write_all_at(f, 0, b"hello").expect("write");
    disk.write_all_at(f, 10, b"xyz")
        .expect("write past the end");
    assert_eq!(disk.len(f), Ok(13));
    let mut buf = [1u8; 13];
    disk.read_exact_at(f, 0, &mut buf).expect("read");
    assert_eq!(&buf, b"hello\0\0\0\0\0xyz");
    let mut past = [0u8; 4];
    assert_eq!(
        disk.read_exact_at(f, 11, &mut past),
        Err(DiskError::UnexpectedEof)
    );
    assert_eq!(disk.bytes_submitted(), 8);

    // set_len truncates, or extends with zeros.
    disk.set_len(f, 3).expect("truncate");
    disk.set_len(f, 6).expect("extend");
    let mut buf = [9u8; 6];
    disk.read_exact_at(f, 0, &mut buf).expect("read");
    assert_eq!(&buf, b"hel\0\0\0");

    // The syncs of a file and of directories (the root has the empty name) succeed; a missing directory is NotFound.
    disk.sync_data(f).expect("sync_data");
    disk.sync_dir(p("a/b")).expect("sync_dir");
    disk.sync_dir(p("a")).expect("sync_dir");
    disk.sync_dir(p("")).expect("sync_dir of the root");
    assert_eq!(disk.sync_dir(p("nope")), Err(DiskError::NotFound));

    // rename replaces the target; list names the files directly in a directory, sorted, and not directories.
    put(&mut disk, p("a/b/z"), b"z");
    put(&mut disk, p("a/b/c"), b"c");
    put(&mut disk, p("a/b/sub/deep"), b"d");
    disk.rename(p("a/b/z"), p("a/b/f"))
        .expect("rename over an existing file");
    assert_eq!(read_file(&mut disk, p("a/b/f")), Ok(b"z".to_vec()));
    assert_eq!(
        disk.list(p("a/b")),
        Ok(vec!["c".to_owned(), "f".to_owned()])
    );
    assert_eq!(disk.list(p("a/b/sub")), Ok(vec!["deep".to_owned()]));
    assert_eq!(disk.list(p("nope")), Ok(vec![]));
    disk.remove(p("a/b/c")).expect("remove");
    assert_eq!(disk.remove(p("a/b/c")), Err(DiskError::NotFound));
    assert_eq!(disk.list(p("a/b")), Ok(vec!["f".to_owned()]));
    assert_eq!(
        disk.rename(p("a/b/gone"), p("a/b/other")),
        Err(DiskError::NotFound)
    );

    // Paths cannot leave the root; a leading `/` or `.` is the root itself, as in the simulator.
    for bad in ["../x", "a/../../x", "..", ""] {
        assert_eq!(disk.create(p(bad)), Err(DiskError::InvalidPath), "{bad:?}");
    }
    assert_eq!(disk.sync_dir(p("../x")), Err(DiskError::InvalidPath));
    disk.create(p("/abs"))
        .expect("an absolute path is relative to the root");
    assert!(root.join("abs").exists());

    // A closed handle is stale, and its slot's next occupant does not make it valid again.
    let old = disk.open(p("a/b/f")).expect("open");
    disk.close(old);
    assert_eq!(disk.len(old), Err(DiskError::StaleHandle));
    let fresh = disk.open(p("a/b/f")).expect("open");
    assert_eq!(disk.len(old), Err(DiskError::StaleHandle));
    assert_eq!(disk.len(fresh), Ok(1));
    disk.close(old); // closing a stale handle is ignored
    assert_eq!(disk.len(fresh), Ok(1));
}

// obligation: I-fs-6
#[test]
fn a_real_sync_failure_latches_the_file_and_is_never_retried() {
    let root = scratch("latch");
    // fsync of a character device fails with EINVAL: a real failed sync, not an injected one.
    std::os::unix::fs::symlink("/dev/null", root.join("dev")).expect("symlink");
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    let file = disk.open(p("dev")).expect("open /dev/null");
    disk.write_all_at(file, 0, b"x").expect("write");
    assert_eq!(disk.sync_data(file), Err(DiskError::SyncFailed));
    assert_eq!(disk.sync_data(file), Err(DiskError::Latched));
    assert_eq!(disk.sync_data(file), Err(DiskError::Latched));
    // Another handle on a regular file is not latched.
    let regular = disk.create(p("regular")).expect("create");
    disk.sync_data(regular).expect("a healthy file syncs");
}

// obligation: I-fs-6
#[test]
fn a_preallocated_file_is_zero_filled_real_storage() {
    let root = scratch("prealloc");
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    let len = (1u64 << 20) + 17;
    let file = disk.preallocate(p("p/f"), len).expect("preallocate");
    assert_eq!(disk.len(file), Ok(len));
    let mut tail = vec![7u8; 4096];
    disk.read_exact_at(file, len - 4096, &mut tail)
        .expect("read the tail");
    assert!(tail.iter().all(|b| *b == 0));
    let blocks = std::fs::metadata(root.join("p/f")).expect("stat").blocks() * 512;
    assert!(blocks >= len, "{blocks} bytes allocated for {len}");
    assert_eq!(disk.create(p("p/f")), Err(DiskError::AlreadyExists));
}

// obligation: I-fs-6
#[test]
fn replace_and_generation_commit_run_over_the_real_file_system() {
    let root = scratch("machinery");
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    replace_atomically(&mut disk, p("d"), "f", b"one").expect("replace");
    replace_atomically(&mut disk, p("d"), "f", b"two").expect("replace");
    assert_eq!(read_file(&mut disk, p("d/f")), Ok(b"two".to_vec()));

    let mut generations = GenerationRoot::new("dom", "dom");
    assert_eq!(generations.current(&mut disk), Ok(None));
    put(&mut disk, &generations.stage(1).join("seg"), &[5u8; 6000]);
    let committed = generations
        .commit(&mut disk, 1, None, &Publication::default())
        .expect("commit");
    assert_eq!(committed.generation, 1);
    let mut reopened = GenerationRoot::new("dom", "dom");
    let opened = reopened
        .current(&mut disk)
        .expect("open")
        .expect("a generation");
    assert_eq!(opened.generation.sealed.len(), 1);
    assert_eq!(opened.generation.sealed[0].path, sealed_path(1, "seg"));
    assert_eq!(opened.generation.sealed[0].len, 6000);
}
