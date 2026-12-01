//! Regression tests for Package 1 (H-2, H-4, M-7 in `sp-durablefs`).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sp_durablefs::{
    Domain, DomainDisk, DurableDisk, Error, GenerationRoot, LatchPolicy, MANIFEST_FANOUT,
    MANIFEST_FILE, Member, MemberGate, Owner, PassProgress, Publication, sealed_path,
    validate_child,
};
use sp_sim::{Disk, DiskConfig, DiskError, DiskResult, Seed, SimDisk, SimFile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Write,
    SyncData,
    SyncDir,
}

struct Armed {
    op: Op,
    error: DiskError,
    skip: u64,
}

#[derive(Clone, Default)]
struct Inject {
    armed: Arc<Mutex<Option<Armed>>>,
    hits: Arc<AtomicU64>,
}

impl Inject {
    fn after(&self, op: Op, skip: u64, error: DiskError) {
        *self.armed.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Armed { op, error, skip });
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::SeqCst)
    }

    fn take(&self, op: Op) -> DiskResult<()> {
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        match armed.take() {
            Some(mut hit) if hit.op == op => {
                if hit.skip > 0 {
                    hit.skip -= 1;
                    *armed = Some(hit);
                    return Ok(());
                }
                self.hits.fetch_add(1, Ordering::SeqCst);
                Err(hit.error)
            }
            other => {
                *armed = other;
                Ok(())
            }
        }
    }
}

#[derive(Clone)]
struct HookDisk {
    inner: Arc<Mutex<SimDisk>>,
    inject: Inject,
}

impl HookDisk {
    fn new(seed: u64) -> (HookDisk, Inject) {
        let inject = Inject::default();
        (
            HookDisk {
                inner: Arc::new(Mutex::new(SimDisk::standalone(
                    DiskConfig::default(),
                    Seed(seed),
                ))),
                inject: inject.clone(),
            },
            inject,
        )
    }

    fn with<R>(&self, f: impl FnOnce(&mut SimDisk) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }
}

impl Disk for HookDisk {
    type File = SimFile;

    fn create(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.with(|d| d.create(path))
    }
    fn open(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.with(|d| d.open(path))
    }
    fn len(&self, file: SimFile) -> DiskResult<u64> {
        self.with(|d| d.len(file))
    }
    fn set_len(&mut self, file: SimFile, len: u64) -> DiskResult<()> {
        self.with(|d| d.set_len(file, len))
    }
    fn read_exact_at(&mut self, file: SimFile, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.with(|d| d.read_exact_at(file, offset, buf))
    }
    fn write_all_at(&mut self, file: SimFile, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inject.take(Op::Write)?;
        self.with(|d| d.write_all_at(file, offset, data))
    }
    fn sync_data(&mut self, file: SimFile) -> DiskResult<()> {
        self.inject.take(Op::SyncData)?;
        self.with(|d| d.sync_data(file))
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.inject.take(Op::SyncDir)?;
        self.with(|d| d.sync_dir(dir))
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.with(|d| d.rename(from, to))
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.with(|d| d.remove(path))
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.with(|d| d.list(dir))
    }
    fn bytes_submitted(&self) -> u64 {
        self.with(|d| d.bytes_submitted())
    }
}

impl DurableDisk for HookDisk {
    fn close(&mut self, file: SimFile) {
        self.with(|d| d.close(file));
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.with(|d| d.lock_owner(path))
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.with(|d| d.list_other(dir))
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.with(|d| d.logical_block_size(dir))
    }
}

fn flip_byte(disk: &HookDisk, rel: &str, offset: u64) {
    disk.with(|d| {
        let path = Path::new("w").join(rel);
        let file = d.open(&path).expect("open to flip");
        let mut b = [0u8; 1];
        d.read_exact_at(file, offset, &mut b).expect("read");
        d.write_all_at(file, offset, &[b[0] ^ 0x55]).expect("write");
        d.sync_data(file).expect("sync");
    });
}

fn make_root_with_merge(dom: &Domain<HookDisk>) -> GenerationRoot<DomainDisk<HookDisk>> {
    let mut root = GenerationRoot::open(dom.disk(), "w").expect("open");
    assert!(root.current().expect("empty").is_none());
    for n in 1..=MANIFEST_FANOUT as u64 {
        root.stage_file(n, &format!("f{n}"), &[n as u8; 128])
            .expect("stage");
        root.commit(
            n,
            n.checked_sub(1).filter(|p| *p > 0),
            &Publication {
                cut: n,
                ..Publication::default()
            },
        )
        .expect("commit");
    }
    root
}

#[test]
fn pass_step_bit_rot_latches_domain_in_process_without_blocking_restart() {
    let (disk, _) = HookDisk::new(701);
    let dom = Domain::open(disk.clone(), "w").expect("domain");
    let mut root = GenerationRoot::open(dom.disk(), "w").expect("root");
    assert!(root.current().expect("empty").is_none());
    root.stage_file(1, "seg-1", &[7u8; 256]).expect("stage");
    root.commit(
        1,
        None,
        &Publication {
            cut: 1,
            ..Publication::default()
        },
    )
    .expect("commit");
    flip_byte(&disk, &sealed_path(1, "seg-1"), 10);

    let mut pass = root.background_pass().expect("pass").expect("gen");
    let err = loop {
        match root.pass_step(&mut pass, 1_000) {
            Ok(PassProgress::Verified(_)) => {}
            Ok(PassProgress::Complete) => panic!("bit rot was missed"),
            Err(e) => break e,
        }
    };
    assert!(matches!(err, Error::FailedClosed(_)), "{err:?}");
    assert!(
        dom.is_latched(),
        "bit rot in pass_step must latch the domain so other members stop serving"
    );
    assert_eq!(dom.disk().gate(), MemberGate::Latched);

    drop(root);
    drop(dom);
    // Restarting on the same disk must still be able to open and re-discover the rot (no spurious UNCERTAIN).
    let dom2 = Domain::open(disk, "w").expect("reopen domain");
    assert!(!dom2.is_latched(), "read-side rot must not write UNCERTAIN");
}

#[test]
fn merge_manifest_bit_rot_latches_domain() {
    let (disk, _) = HookDisk::new(702);
    let dom = Domain::open(disk.clone(), "w").expect("domain");
    let mut root = make_root_with_merge(&dom);
    flip_byte(&disk, &sealed_path(2, MANIFEST_FILE), 10);

    let res = root.merge_manifest(MANIFEST_FANOUT as u64 + 1, Some(MANIFEST_FANOUT as u64));
    assert!(matches!(res, Err(Error::Corrupt(_))), "{res:?}");
    assert!(
        dom.is_latched(),
        "bit rot found in merge_manifest must latch the domain"
    );
}

#[test]
fn domain_disk_sync_dir_exhausted_latches_under_both_policies() {
    for policy in [LatchPolicy::SyncOnly, LatchPolicy::AnyError] {
        let (disk, inject) = HookDisk::new(703);
        let dom = Domain::open(disk, "w").expect("domain");
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        let f = handle.create(Path::new("w/a")).expect("create");
        handle.close(f);

        inject.after(Op::SyncDir, 0, DiskError::Exhausted);
        assert_eq!(handle.sync_dir(Path::new("w")), Err(DiskError::Exhausted));
        assert!(
            dom.is_latched(),
            "{policy:?}: sync_dir failing with Exhausted after mutation must latch the domain"
        );
    }
}

#[test]
fn stage_file_enospc_write_latches_domain() {
    let (disk, inject) = HookDisk::new(704);
    let dom = Domain::open(disk, "w").expect("domain");
    let mut root = GenerationRoot::open(dom.disk(), "w").expect("root");
    assert!(root.current().expect("empty").is_none());

    inject.after(Op::Write, 0, DiskError::DiskLost);
    let res = root.stage_file(1, "s1", &[1u8; 64]);
    assert!(res.is_err());
    assert!(
        dom.is_latched(),
        "ENOSPC (DiskLost) on stage_file write must latch the domain"
    );
}

#[test]
fn publish_enospc_write_of_manifest_and_root_latches_domain() {
    for skip in 0..=1u64 {
        let (disk, inject) = HookDisk::new(705 + skip);
        let dom = Domain::open(disk, "w").expect("domain");
        let mut root = GenerationRoot::open(dom.disk(), "w").expect("root");
        assert!(root.current().expect("empty").is_none());
        root.stage_file(1, "s1", &[1u8; 64]).expect("stage");

        // skip=0 hits MANIFEST write, skip=1 hits root-1 write.
        inject.after(Op::Write, skip, DiskError::DiskLost);
        let res = root.commit(
            1,
            None,
            &Publication {
                cut: 1,
                ..Publication::default()
            },
        );
        assert!(res.is_err(), "skip={skip}: expected failure");
        assert_eq!(inject.hits(), 1, "skip={skip}: injected write was not hit");
        assert!(
            dom.is_latched(),
            "skip={skip}: ENOSPC (DiskLost) during publish write must latch the domain"
        );
    }
}

#[test]
fn merge_manifest_sync_dir_exhausted_latches_domain() {
    let live = MANIFEST_FANOUT as u64;
    for skip in 0..4u64 {
        let (disk, inject) = HookDisk::new(710 + skip);
        let dom = Domain::open(disk, "w").expect("domain");
        let mut root = make_root_with_merge(&dom);

        inject.after(Op::SyncDir, skip, DiskError::Exhausted);
        let res = root.merge_manifest(live + 1, Some(live));
        if inject.hits() == 0 {
            assert!(res.is_ok());
            assert!(skip >= 2, "expected at least 2 sync_dir calls in merge");
            break;
        }
        assert!(res.is_err(), "skip={skip}: expected error");
        assert!(
            dom.is_latched(),
            "skip={skip}: sync_dir Exhausted after merge file write must latch the domain"
        );
    }
}

#[test]
fn validate_child_rejects_domain_identity_file_name() {
    assert!(
        validate_child("DOMAIN").is_err(),
        "DOMAIN is a root identity file and must be in RESERVED"
    );
}

#[test]
fn publish_short_write_and_staged_sync_exhausted_latch_domain() {
    // 1. ShortWrite during publish (MANIFEST, root-1, CURRENT.tmp) must latch in Plan::Delta too.
    for skip in 0..=2u64 {
        let (disk, inject) = HookDisk::new(721 + skip);
        let dom = Domain::open(disk, "w").expect("domain");
        let mut root = GenerationRoot::open(dom.disk(), "w").expect("root");
        assert!(root.current().expect("empty").is_none());
        root.stage_file(1, "s1", &[1u8; 64]).expect("stage");

        inject.after(Op::Write, skip, DiskError::ShortWrite { written: 8 });
        let res = root.commit(
            1,
            None,
            &Publication {
                cut: 1,
                ..Publication::default()
            },
        );
        assert!(res.is_err(), "skip={skip}: expected error");
        assert_eq!(inject.hits(), 1, "skip={skip}: injected ShortWrite not hit");
        assert!(
            dom.is_latched(),
            "skip={skip}: ShortWrite during publish must latch the domain"
        );
    }

    // 2. Exhausted on sync_data of staged file or CURRENT.tmp must latch GenerationRoot state too.
    for skip in [0u64, 3] {
        let (disk, inject) = HookDisk::new(730 + skip);
        let dom = Domain::open(disk, "w").expect("domain");
        let mut root = GenerationRoot::open(dom.disk(), "w").expect("root");
        assert!(root.current().expect("empty").is_none());
        root.stage_file(1, "s1", &[1u8; 64]).expect("stage");

        inject.after(Op::SyncData, skip, DiskError::Exhausted);
        let res = root.commit(
            1,
            None,
            &Publication {
                cut: 1,
                ..Publication::default()
            },
        );
        assert!(res.is_err(), "skip={skip}: expected sync_data error");
        assert_eq!(inject.hits(), 1, "skip={skip}: sync_data was not hit");
        assert!(dom.is_latched(), "skip={skip}: domain must be latched");
        assert!(
            matches!(root.next_generation(), Err(Error::Latched)),
            "skip={skip}: GenerationRoot must transition to State::Latched when sync_data latches domain"
        );
    }
}

#[cfg(target_os = "linux")]
mod linux_only {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use sp_durablefs::{Domain, DurableDisk, Error, LatchPolicy, LinuxDisk, Member};
    use sp_sim::DiskError;

    fn tmp_dir(label: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "sp-pkg1-{label}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).expect("mkdir");
        p
    }

    #[test]
    fn linux_disk_confined_returns_io_error_and_latches_strict_handle() {
        let base = tmp_dir("confined");
        let locked = base.join("w/sub");
        fs::create_dir_all(&locked).expect("mkdir");
        let disk = LinuxDisk::new(&base).expect("disk");
        let dom = Domain::open(disk, "w").expect("domain");
        let mut strict = dom.disk();
        strict.set_latch_policy(LatchPolicy::AnyError);

        // Make w/sub unsearchable (mode 0000) so lstat("w/sub/file") fails with EACCES.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let raw_disk = LinuxDisk::new(&base).expect("raw disk");
        let raw_confined = raw_disk.confined(Path::new("w/sub/file"));
        // lock_owner on a strict DomainDisk checks confined() BEFORE any file open:
        let lock_res = strict.lock_owner(Path::new("w/sub/LOCK"));
        // Restore perms before assertions so cleanup always succeeds.
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&base);

        assert_eq!(
            raw_confined,
            Err(DiskError::DiskLost),
            "EACCES in LinuxDisk::confined must return Err(DiskLost), got {raw_confined:?}"
        );
        assert_eq!(
            lock_res.err(),
            Some(DiskError::DiskLost),
            "EACCES in confined during lock_owner must propagate as DiskLost"
        );
        assert!(
            dom.is_latched(),
            "I/O error in confined during lock_owner must latch a strict DomainDisk"
        );
    }

    #[test]
    fn domain_open_checks_uncertain_and_nesting_without_o_rdwr() {
        // 1. Read-only UNCERTAIN file must open latched (not fail with EACCES/DiskLost).
        let base1 = tmp_dir("ro-uncertain");
        let w = base1.join("w");
        fs::create_dir_all(&w).expect("mkdir");
        let unc = w.join("UNCERTAIN");
        fs::write(&unc, b"latched\n").expect("write");
        fs::set_permissions(&unc, fs::Permissions::from_mode(0o444)).expect("chmod 444");

        let disk1 = LinuxDisk::new(&base1).expect("disk1");
        let dom1 = Domain::open(disk1, "w");
        let _ = fs::set_permissions(&unc, fs::Permissions::from_mode(0o644));
        let _ = fs::remove_dir_all(&base1);
        let dom1 = dom1.expect("read-only UNCERTAIN must open as latched, not DiskLost");
        assert!(dom1.is_latched());
        drop(dom1);

        // 2. Read-only parent DOMAIN file must be detected as Error::Nested (not DiskLost).
        let base2 = tmp_dir("ro-parent");
        let child = base2.join("outer/inner");
        fs::create_dir_all(&child).expect("mkdir");
        let parent_domain = base2.join("outer/DOMAIN");
        fs::write(&parent_domain, b"soundpost write domain v1\n").expect("write");
        fs::set_permissions(&parent_domain, fs::Permissions::from_mode(0o444)).expect("chmod 444");
        fs::set_permissions(base2.join("outer"), fs::Permissions::from_mode(0o555))
            .expect("chmod 555");

        let disk2 = LinuxDisk::new(&base2).expect("disk2");
        let res = Domain::open(disk2, "outer/inner");
        let _ = fs::set_permissions(base2.join("outer"), fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&parent_domain, fs::Permissions::from_mode(0o644));
        let _ = fs::remove_dir_all(&base2);

        assert!(
            matches!(res, Err(Error::Nested)),
            "read-only parent DOMAIN file must return Error::Nested, got {:?}",
            res.err()
        );
    }

    #[test]
    fn domain_open_fails_closed_when_uncertain_is_symlink_or_directory() {
        // 1. Symlink named UNCERTAIN must NOT open unlatched!
        let base1 = tmp_dir("symlink-uncertain");
        let w1 = base1.join("w");
        fs::create_dir_all(&w1).expect("mkdir");
        std::os::unix::fs::symlink("/nonexistent-target", w1.join("UNCERTAIN")).expect("symlink");

        let disk1 = LinuxDisk::new(&base1).expect("disk1");
        let res1 = Domain::open(disk1, "w");
        let _ = fs::remove_dir_all(&base1);
        if let Ok(dom) = res1 {
            assert!(
                dom.is_latched(),
                "symlink named UNCERTAIN must fail closed (latched), not open unlatched"
            );
        }

        // 2. Directory named UNCERTAIN must NOT open unlatched!
        let base2 = tmp_dir("dir-uncertain");
        let w2 = base2.join("w");
        fs::create_dir_all(w2.join("UNCERTAIN")).expect("mkdir");

        let disk2 = LinuxDisk::new(&base2).expect("disk2");
        let res2 = Domain::open(disk2, "w");
        let _ = fs::remove_dir_all(&base2);
        if let Ok(dom) = res2 {
            assert!(
                dom.is_latched(),
                "directory named UNCERTAIN must fail closed (latched), not open unlatched"
            );
        }
    }
}
