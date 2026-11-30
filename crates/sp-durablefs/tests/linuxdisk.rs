//! `LinuxDisk` over a real file system: the `sp_sim::Disk` contract, a real sync failure, preallocation.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use common::{Ctl, Gate, Recorder, Rooted, child, put, scratch};
use sp_durablefs::{
    Domain, DurableDisk, Error, FullReason, KillHarness, LinuxDisk, NoCrash, Publication,
    Verification, read_file, replace_atomically, sealed_path,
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

/// Opens the domain `dom` on `disk` (the lifetime lock) and its generation roots on it.
fn gr<D: sp_durablefs::DurableDisk>(disk: D) -> Result<Rooted<D>, Error> {
    Rooted::open(disk, "dom", "dom", NoCrash)
}

// obligation: I-fs-6
#[test]
fn replace_and_generation_commit_run_over_the_real_file_system() {
    let _serial = common::serial();
    let root = scratch("machinery");
    let mut disk = LinuxDisk::new(&root).expect("a disk");
    replace_atomically(&mut disk, p("d"), "f", b"one").expect("replace");
    replace_atomically(&mut disk, p("d"), "f", b"two").expect("replace");
    assert_eq!(read_file(&mut disk, p("d/f")), Ok(b"two".to_vec()));

    let mut generations = gr(disk).expect("open");
    assert_eq!(generations.current(), Ok(None));
    generations
        .stage_file(1, "seg", &[5u8; 6000])
        .expect("stage");
    let committed = generations
        .commit(1, None, &Publication::default())
        .expect("commit");
    assert_eq!(committed.generation, 1);
    let disk = generations.into_disk(); // one owner at a time
    let mut reopened = gr(disk).expect("open");
    let opened = reopened.current().expect("open").expect("a generation");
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

/// Generation 1 of the domain `dom` on `disk`; the disk comes back.
fn domain_with_generation_one<D: sp_durablefs::DurableDisk>(disk: D) -> D {
    let mut domain = gr(disk).expect("open");
    domain.current().expect("open");
    domain.stage_file(1, "seg", &[1u8; 4000]).expect("stage");
    domain
        .commit(1, None, &Publication::default())
        .expect("commit generation 1");
    domain.into_disk()
}

// obligation: I-fs-10
#[test]
fn a_second_object_cannot_open_a_domain_that_is_owned() {
    let _serial = common::serial();
    let root = scratch("owner-in-process");
    let disk_a = LinuxDisk::new(&root).expect("a disk");
    let mut a = gr(disk_a).expect("open");
    assert_eq!(a.current(), Ok(None));
    // The owner holds the domain for its whole lifetime, whatever disk another object brings.
    let disk_b = LinuxDisk::new(&root).expect("a disk");
    assert!(matches!(gr(disk_b).map(|_| ()), Err(Error::Owned)));
    // Dropping the owner releases it.
    drop(a);
    let disk_b = LinuxDisk::new(&root).expect("a disk");
    let mut b = gr(disk_b).expect("the domain is free again");
    assert_eq!(b.current(), Ok(None));
}

// obligation: I-fs-10
#[test]
fn a_second_process_cannot_open_a_domain_that_is_owned() {
    let _serial = common::serial();
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    let root = scratch("owner-processes");
    let owner = harness
        .start(&child::scenario(&["own", root.to_str().expect("UTF-8")]))
        .expect("start the owner");
    let signal = root.join("owner-open");
    for _ in 0..500 {
        if signal.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(signal.exists(), "the owner never opened the domain");
    // This process and a fresh child are both second owners.
    let disk = LinuxDisk::new(&root).expect("a disk");
    assert!(matches!(gr(disk).map(|_| ()), Err(Error::Owned)));
    assert_eq!(
        harness
            .run(&child::scenario(&["open", root.to_str().expect("UTF-8")]))
            .expect("the second child"),
        "owned"
    );
    std::fs::write(root.join("release"), b"").expect("release the owner");
    assert_eq!(owner.finish().expect("the owner"), "done");
    // A dead owner holds nothing.
    let disk = LinuxDisk::new(&root).expect("a disk");
    let mut domain = gr(disk).expect("the owner is gone");
    assert_eq!(domain.current(), Ok(None));
}

// obligation: I-fs-11
#[test]
fn a_disk_root_is_provisioned_durably_even_when_it_already_exists() {
    use std::os::unix::fs::PermissionsExt;
    let base = scratch("provision");
    let root = base.join("disk");
    std::fs::create_dir_all(&root).expect("create the root");
    // The parent can be searched but not read: the entry of `disk` in it cannot be synced, so the root cannot be
    // certified, existing or not.
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o311)).expect("chmod");
    let privileged = std::fs::File::open(&base).is_ok();
    let result = LinuxDisk::new(&root).map(|_| ());
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    if privileged {
        eprintln!("skipped: permissions are not enforced for this user");
        return;
    }
    assert!(
        result.is_err(),
        "an existing root was not certified: {result:?}"
    );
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

// obligation: I-fs-5, I-fs-13
#[test]
fn after_an_uncertain_publication_the_domain_needs_an_acknowledgement() {
    let _serial = common::serial();
    // Where the directory sync that follows the rename of CURRENT falls.
    let at = {
        let ctl = Ctl::new();
        let disk = Gate::new(
            LinuxDisk::new(scratch("quarantine-dry")).expect("a disk"),
            &ctl,
        );
        let disk = domain_with_generation_one(disk);
        let recorder = Recorder::new(&ctl);
        let mut domain = Rooted::open(disk, "dom", "dom", &recorder).expect("open");
        domain.current().expect("open");
        ctl.begin(usize::MAX);
        domain.stage_file(2, "t", &[2u8; 1000]).expect("stage");
        domain
            .commit(2, Some(1), &Publication::default())
            .expect("commit");
        recorder.ops_at("current_replaced")
    };

    let root = scratch("quarantine");
    let ctl = Ctl::new();
    let disk = Gate::new(LinuxDisk::new(&root).expect("a disk"), &ctl);
    let disk = domain_with_generation_one(disk);
    let mut publisher = gr(disk).expect("open");
    publisher.current().expect("open");
    // Counted from here, as in the dry run: the staging operations, then the commit's.
    ctl.begin_failing(at);
    publisher.stage_file(2, "t", &[2u8; 1000]).expect("stage");
    assert_eq!(
        publisher.commit(2, Some(1), &Publication::default()),
        Err(Error::PublicationUncertain(DiskError::SyncFailed))
    );
    // The renamed CURRENT is visible through the page cache, but nothing proves it is on the medium. While the
    // failed owner lives nobody else can open the domain; once it is gone the next open meets the marker, which
    // only an operator's acknowledgement (after a reboot or a cache drop) clears.
    let other_disk = LinuxDisk::new(&root).expect("a disk");
    assert!(matches!(gr(other_disk).map(|_| ()), Err(Error::Owned)));
    drop(publisher);
    assert!(root.join("dom").join("UNCERTAIN").exists(), "the marker");
    let other_disk = LinuxDisk::new(&root).expect("a disk");
    let mut successor = gr(other_disk).expect("open");
    assert_eq!(successor.current(), Err(Error::NeedsAcknowledgement));
    assert_eq!(successor.current(), Err(Error::NeedsAcknowledgement));
    successor.acknowledge_uncertain().expect("acknowledge");
    let opened = successor.current().expect("open").expect("a generation");
    assert_eq!(opened.verification, Verification::Full(FullReason::Absent));
    assert!(!root.join("dom").join("UNCERTAIN").exists());
}

// obligation: I-mut-9
#[test]
fn a_quarantine_outlives_a_marker_that_could_not_be_written_until_the_acknowledgement() {
    let _serial = common::serial();
    // Where the directory sync that follows the rename of CURRENT falls.
    let at = {
        let ctl = Ctl::new();
        let disk = Gate::new(
            LinuxDisk::new(scratch("quarantine-nomarker-dry")).expect("a disk"),
            &ctl,
        );
        let disk = domain_with_generation_one(disk);
        let recorder = Recorder::new(&ctl);
        let mut domain = Rooted::open(disk, "dom", "dom", &recorder).expect("open");
        domain.current().expect("open");
        ctl.begin(usize::MAX);
        domain.stage_file(2, "t", &[2u8; 1000]).expect("stage");
        domain
            .commit(2, Some(1), &Publication::default())
            .expect("commit");
        recorder.ops_at("current_replaced")
    };

    let root = scratch("quarantine-nomarker");
    let ctl = Ctl::new();
    let disk = Gate::new(LinuxDisk::new(&root).expect("a disk"), &ctl);
    let disk = domain_with_generation_one(disk);
    let mut publisher = gr(disk).expect("open");
    publisher.current().expect("open");
    // The process loses its disk at the directory sync after the rename: the publication is uncertain, and the
    // marker cannot be written either, so the in-process quarantine is all that refuses the domain.
    ctl.begin(at);
    publisher.stage_file(2, "t", &[2u8; 1000]).expect("stage");
    assert!(matches!(
        publisher.commit(2, Some(1), &Publication::default()),
        Err(Error::PublicationUncertain(_))
    ));
    drop(publisher);
    assert!(!root.join("dom").join("UNCERTAIN").exists(), "no marker");
    let mut successor = gr(LinuxDisk::new(&root).expect("a disk")).expect("open");
    assert_eq!(successor.current(), Err(Error::NeedsAcknowledgement));
    successor.acknowledge_uncertain().expect("acknowledge");
    drop(successor);
    // the acknowledgement lifted the quarantine for the next opener too
    let mut reopened = gr(LinuxDisk::new(&root).expect("a disk")).expect("open");
    let opened = reopened.current().expect("open").expect("a generation");
    assert_eq!(opened.verification, Verification::Full(FullReason::Absent));
}

// obligation: I-fs-8
#[test]
fn nested_entries_in_a_staged_generation_are_refused_not_dropped() {
    let _serial = common::serial();
    for (what, nested) in [("a subdirectory", "sub/deep"), ("a symbolic link", "")] {
        let root = scratch(&format!("nested-{}", what.replace(' ', "-")));
        let disk = LinuxDisk::new(&root).expect("a disk");
        let mut domain = gr(disk).expect("open");
        domain.current().expect("open");
        domain.stage_file(1, "seg", &[1u8; 100]).expect("stage");
        let staging = root.join("dom").join(sealed_path(1, "x"));
        let staging = staging.parent().expect("the staging directory");
        if nested.is_empty() {
            std::os::unix::fs::symlink("/dev/null", staging.join("link")).expect("symlink");
        } else {
            let target = staging.join(nested);
            std::fs::create_dir_all(target.parent().expect("a parent")).expect("mkdir");
            std::fs::write(&target, b"hidden").expect("write");
        }
        let refused = domain.commit(1, None, &Publication::default());
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{what}: {refused:?}"
        );
        let disk = domain.into_disk(); // one owner at a time
        // Nothing was published.
        assert_eq!(gr(disk).expect("open").current(), Ok(None), "{what}");
    }
}

/// Restores the working directory when dropped, whatever the test did.
struct Cwd(std::path::PathBuf);

impl Drop for Cwd {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

// obligation: I-fs-17
#[test]
fn a_disk_root_is_resolved_at_construction_so_a_chdir_cannot_redirect_its_io() {
    let _serial = common::serial();
    let base = scratch("relative-root");
    let elsewhere = base.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("mkdir");
    let _restore = Cwd(std::env::current_dir().expect("cwd"));

    std::env::set_current_dir(&base).expect("chdir");
    let mut disk = LinuxDisk::new("disk").expect("a disk with a relative root");
    // The working directory moves: the disk still writes under the directory it was built for.
    std::env::set_current_dir(&elsewhere).expect("chdir");
    put(&mut disk, p("a/f"), b"data");
    assert_eq!(read_file(&mut disk, p("a/f")), Ok(b"data".to_vec()));
    assert!(
        base.join("disk").join("a").join("f").exists(),
        "the file is not under the root the disk was built for"
    );
    assert!(
        !elsewhere.join("disk").exists(),
        "I/O followed the working directory"
    );
    // The domain lock follows the root too: opened after the working directory moved, it is still the lock of the
    // directory the disk was built for, so an opener that names that directory absolutely is refused.
    std::env::set_current_dir(&base).expect("chdir");
    let relative = LinuxDisk::new("disk").expect("a disk");
    std::env::set_current_dir(&elsewhere).expect("chdir");
    let a = gr(relative).expect("open");
    let absolute = LinuxDisk::new(base.join("disk")).expect("a disk");
    assert!(matches!(gr(absolute).map(|_| ()), Err(Error::Owned)));
    drop(a);

    // A root that cannot be resolved is refused (here: below a regular file).
    let file = base.join("not-a-directory");
    std::fs::write(&file, b"x").expect("write");
    assert!(LinuxDisk::new(file.join("root")).is_err());
}

// obligation: I-wal-8
#[test]
fn a_domain_nested_in_or_around_another_is_refused_across_processes() {
    let _serial = common::serial();
    let harness = KillHarness::reexec("crash_child_entry").expect("the test binary path");
    let root = scratch("nested-processes");
    let root_str = root.to_str().expect("UTF-8");
    let at = |dir: &str| {
        harness
            .run(&child::scenario(&["open-at", root_str, dir]))
            .expect("the child")
    };
    let parent = gr_at(LinuxDisk::new(&root).expect("a disk"), "a/b").expect("the first domain");
    // Another process cannot open a domain around the live one, inside it, or the live one itself.
    assert_eq!(at("a"), "refused", "a domain around a live domain");
    assert_eq!(at("a/b/c"), "refused", "a domain inside a live domain");
    assert_eq!(at("a/b"), "owned", "the live domain itself");
    assert_eq!(at("z"), "opened", "an unrelated domain");
    drop(parent);
    // The identity file outlives the owner: nested and overlapping domains cannot exist at all.
    assert_eq!(at("a"), "refused", "a domain around a dead domain");
    assert_eq!(at("a/b/c"), "refused", "a domain inside a dead domain");
    assert_eq!(at("a/b"), "opened", "the dead domain itself");
}

/// Opens the domain at `dir` of `disk` and its generation root (the lifetime lock and the root).
fn gr_at<D: sp_durablefs::DurableDisk>(disk: D, dir: &str) -> Result<Rooted<D>, Error> {
    Rooted::open(disk, dir, "dom", NoCrash)
}

// obligation: I-wal-8
#[test]
fn a_symbolic_link_is_not_followed_by_any_path_of_a_domain() {
    use std::os::unix::fs::symlink;
    let root = scratch("symlinks");
    let outside = scratch("symlinks-outside");
    let domain = Domain::open(LinuxDisk::new(&root).expect("a disk"), "d").expect("a domain");
    let mut disk = domain.disk();
    let file = disk.create(p("d/real/f")).expect("create");
    disk.close(file);
    symlink(root.join("d/real"), root.join("d/alias")).expect("a link to a sibling");
    symlink(&outside, root.join("d/out")).expect("a link out of the root");
    symlink(root.join("d/real/f"), root.join("d/real/flink")).expect("a link to a file");
    // The real path works; no alias of it does, for any operation, whatever the link points at.
    let open = disk.open(p("d/real/f")).expect("the real path");
    disk.close(open);
    for alias in ["d/alias/f", "d/out/f", "d/real/flink"] {
        assert_eq!(
            disk.open(p(alias)),
            Err(DiskError::InvalidPath),
            "open {alias}"
        );
        assert_eq!(
            disk.create(p(alias)),
            Err(DiskError::InvalidPath),
            "create {alias}"
        );
        assert_eq!(
            disk.remove(p(alias)),
            Err(DiskError::InvalidPath),
            "remove {alias}"
        );
        assert_eq!(
            disk.rename(p(alias), p("d/moved")),
            Err(DiskError::InvalidPath),
            "rename {alias}"
        );
    }
    for alias in ["d/alias", "d/out"] {
        assert_eq!(
            disk.list(p(alias)),
            Err(DiskError::InvalidPath),
            "list {alias}"
        );
        assert_eq!(
            disk.sync_dir(p(alias)),
            Err(DiskError::InvalidPath),
            "sync {alias}"
        );
    }
    assert!(
        !outside.join("f").exists(),
        "nothing was created through a link"
    );
    // A domain whose own root is reached through a link is refused.
    drop(disk);
    drop(domain);
    symlink(root.join("d"), root.join("link-root")).expect("a link to the root");
    assert!(matches!(
        Domain::open(LinuxDisk::new(&root).expect("a disk"), "link-root").map(|_| ()),
        Err(Error::Disk(DiskError::InvalidPath))
    ));
}
