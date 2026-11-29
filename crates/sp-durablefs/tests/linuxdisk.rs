//! `LinuxDisk` over a real file system: the `sp_sim::Disk` contract, a real sync failure, preallocation.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use common::{Gate, Recorder, Rendezvous, child, put, scratch};
use sp_durablefs::{
    DurableDisk, Error, GenerationRoot, KillHarness, LinuxDisk, Publication, read_file,
    replace_atomically, sealed_path,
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

/// The crash child (see `common::child`): the test binary re-executes itself and runs only this test.
#[test]
#[ignore = "the crash child of the process-kill tests, run by KillHarness"]
fn crash_child_entry() {
    child::run_from_env();
}

/// Generation 1 of the domain `dom` under `disk`.
fn domain_with_generation_one<D: DurableDisk>(disk: &mut D) {
    let mut domain = GenerationRoot::new("dom", "dom");
    domain.current(disk).expect("open");
    domain
        .stage_file(disk, 1, "seg", &[1u8; 4000])
        .expect("stage");
    domain
        .commit(disk, 1, None, &Publication::default())
        .expect("commit generation 1");
}

// obligation: I-fs-4
#[test]
fn publishers_in_two_threads_cannot_both_succeed() {
    // (generation of A, generation of B): different generations, and the same one.
    for (case, (n_a, n_b)) in [(3u64, 2u64), (2, 2)].into_iter().enumerate() {
        let root = scratch(&format!("race-threads-{case}"));
        domain_with_generation_one(&mut LinuxDisk::new(&root).expect("a disk"));
        // Both publishers pass their check of the current generation, then meet before they publish; a lock that
        // serializes them keeps the second out, and the first goes on after the wait.
        let hook = Rendezvous::new("staged_dirs_synced", Duration::from_millis(700));
        // Each publisher has a disk and a domain object of its own, opened (generation 1) and staged before either
        // one publishes.
        let ready: Vec<_> = [("a", n_a), ("b", n_b)]
            .into_iter()
            .map(|(name, n)| {
                let mut disk = LinuxDisk::new(&root).expect("a disk of its own");
                let mut domain = GenerationRoot::with_crash("dom", "dom", hook.clone());
                domain.current(&mut disk).expect("open");
                domain
                    .stage_file(&mut disk, n, name, &[9u8; 3000])
                    .expect("stage");
                (n, disk, domain)
            })
            .collect();
        let publishers: Vec<_> = ready
            .into_iter()
            .map(|(n, mut disk, mut domain)| {
                std::thread::spawn(move || {
                    domain.commit(&mut disk, n, Some(1), &Publication::default())
                })
            })
            .collect();
        let results: Vec<_> = publishers
            .into_iter()
            .map(|p| p.join().expect("a publisher"))
            .collect();
        let winners: Vec<u64> = results
            .iter()
            .zip([n_a, n_b])
            .filter(|(r, _)| r.is_ok())
            .map(|(_, n)| n)
            .collect();
        assert_eq!(winners.len(), 1, "case {case}: {results:?}");
        let loser = results.iter().find(|r| r.is_err()).expect("a loser");
        assert_eq!(
            loser.as_ref().unwrap_err(),
            &Error::Stale {
                current: Some(winners[0])
            },
            "case {case}"
        );
        let opened = GenerationRoot::new("dom", "dom")
            .current(&mut LinuxDisk::new(&root).expect("a disk"))
            .expect("reopen")
            .expect("a generation");
        assert_eq!(opened.generation.generation, winners[0], "case {case}");
    }
}

// obligation: I-fs-4
#[test]
fn publishers_in_two_processes_cannot_both_succeed() {
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    let root = scratch("race-processes");
    let root = root.to_str().expect("a UTF-8 scratch path");
    assert_eq!(
        harness
            .run(&child::scenario(&["race-setup", root]))
            .expect("setup"),
        "ok"
    );
    // Two processes publish different generations from generation 1, overlapping at the rendezvous.
    let a = harness
        .start(&child::scenario(&["race", root, "3", "a"]))
        .expect("start a");
    let b = harness
        .start(&child::scenario(&["race", root, "2", "b"]))
        .expect("start b");
    let mut answers = [a.finish().expect("a"), b.finish().expect("b")];
    answers.sort();
    assert_eq!(answers, ["ok", "stale"], "exactly one publisher wins");
}

// obligation: I-fs-6
#[test]
fn a_failed_sync_latches_the_file_not_only_its_handle() {
    let root = scratch("latch-reopen");
    // Two names for one inode: /dev/null, whose fsync fails with EINVAL.
    std::os::unix::fs::symlink("/dev/null", root.join("dev")).expect("symlink");
    std::os::unix::fs::symlink("/dev/null", root.join("alias")).expect("symlink");
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    let file = disk.open(p("dev")).expect("open");
    assert_eq!(disk.sync_data(file), Err(DiskError::SyncFailed));
    disk.close(file);
    // Reopening the same file, under any name, does not clear the latch: the kernel may have dropped the dirty
    // pages, and a later success would certify nothing.
    for name in ["dev", "alias"] {
        let again = disk.open(p(name)).expect("reopen");
        assert_eq!(disk.sync_data(again), Err(DiskError::Latched), "{name}");
        disk.close(again);
    }
    // A different file is not affected.
    let regular = disk.create(p("regular")).expect("create");
    disk.sync_data(regular).expect("a healthy file syncs");
}

// obligation: I-fs-5
#[test]
fn after_an_uncertain_publication_no_object_of_the_process_opens_the_domain() {
    // Where the directory sync that follows the rename of CURRENT falls.
    let at = {
        let counter = Rc::new(Cell::new(0));
        let mut disk = Gate::new(
            LinuxDisk::new(scratch("quarantine-dry")).expect("a disk"),
            counter.clone(),
        );
        domain_with_generation_one(&mut disk);
        let recorder = Recorder::new(counter.clone());
        let mut domain = GenerationRoot::with_crash("dom", "dom", &recorder);
        domain.current(&mut disk).expect("open");
        disk.begin(usize::MAX);
        domain
            .stage_file(&mut disk, 2, "t", &[2u8; 1000])
            .expect("stage");
        domain
            .commit(&mut disk, 2, Some(1), &Publication::default())
            .expect("commit");
        recorder.ops_at("current_replaced")
    };

    let root = scratch("quarantine");
    let counter = Rc::new(Cell::new(0));
    let mut disk = Gate::new(LinuxDisk::new(&root).expect("a disk"), counter);
    domain_with_generation_one(&mut disk);
    let mut publisher = GenerationRoot::new("dom", "dom");
    publisher.current(&mut disk).expect("open");
    // Another object of the same process, with a disk of its own, opened before the failure.
    let mut bystander_disk = LinuxDisk::new(&root).expect("a disk");
    let mut bystander = GenerationRoot::new("dom", "dom");
    bystander.current(&mut bystander_disk).expect("open");

    // Counted from here, as in the dry run: the staging operations, then the commit's.
    disk.begin_failing(at);
    publisher
        .stage_file(&mut disk, 2, "t", &[2u8; 1000])
        .expect("stage");
    assert_eq!(
        publisher.commit(&mut disk, 2, Some(1), &Publication::default()),
        Err(Error::PublicationUncertain(DiskError::SyncFailed))
    );
    // The renamed CURRENT is visible through the page cache, but nothing proves it is on the medium: no object of
    // this process serves or changes the domain again, whatever disk it holds; a restart decides.
    let mut fresh_disk = LinuxDisk::new(&root).expect("a disk");
    assert_eq!(
        GenerationRoot::new("dom", "dom").current(&mut fresh_disk),
        Err(Error::Uncertain)
    );
    assert_eq!(
        bystander.commit(&mut bystander_disk, 3, Some(1), &Publication::default()),
        Err(Error::Uncertain)
    );
    assert_eq!(
        bystander.discard(&mut bystander_disk, 3),
        Err(Error::Uncertain)
    );
}

// obligation: I-fs-8
#[test]
fn nested_entries_in_a_staged_generation_are_refused_not_dropped() {
    for (what, nested) in [("a subdirectory", "sub/deep"), ("a symbolic link", "")] {
        let root = scratch(&format!("nested-{}", what.replace(' ', "-")));
        let mut disk = LinuxDisk::new(&root).expect("a disk");
        let mut domain = GenerationRoot::new("dom", "dom");
        domain.current(&mut disk).expect("open");
        domain
            .stage_file(&mut disk, 1, "seg", &[1u8; 100])
            .expect("stage");
        if nested.is_empty() {
            std::os::unix::fs::symlink("/dev/null", root.join(domain.stage(1)).join("link"))
                .expect("symlink");
        } else {
            put(&mut disk, &domain.stage(1).join(nested), b"hidden");
        }
        let refused = domain.commit(&mut disk, 1, None, &Publication::default());
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{what}: {refused:?}"
        );
        // Nothing was published.
        assert_eq!(
            GenerationRoot::new("dom", "dom").current(&mut disk),
            Ok(None),
            "{what}"
        );
    }
}
