//! Row `O110-18` (ruling R-34): running out of descriptors or memory is not an unknown persistence outcome. A refused
//! open, a refused existence probe and a refused path check changed nothing on the medium, so none of them latches the
//! write domain (ruling R-14 latches on the uncertainty of a sync or a write), whatever the policy of the handle. A
//! write of a strict handle still latches, and so does every other failure of a probe.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sp_durablefs::{
    Domain, DomainDisk, DurableDisk, GenerationRoot, LatchPolicy, MANIFEST_FANOUT, Member, Owner,
    Publication,
};
use sp_sim::{Disk, DiskConfig, DiskError, DiskResult, Seed, SimDisk, SimFile};

/// The call that the next failure is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Open,
    /// A `create` that is refused before it made an entry.
    Create,
    /// A `create` that made its entry and then reported the refusal (an `ENOMEM` after the entry was made).
    CreateAfter,
    Remove,
    Write,
    Confined,
    Read,
}

/// The failure a [`Starve`] has armed: the `skip + 1`-th next call of one kind fails with `error`.
struct Armed {
    call: Call,
    error: DiskError,
    skip: u64,
}

/// The control of a [`Starved`] disk: the next call of one kind fails with the given error, once.
#[derive(Clone, Default)]
struct Starve {
    armed: Arc<Mutex<Option<Armed>>>,
    met: Arc<AtomicU64>,
}

impl Starve {
    fn next(&self, call: Call, error: DiskError) {
        self.after(call, 0, error);
    }

    /// Skips `skip` calls of the kind, then fails the next one.
    fn after(&self, call: Call, skip: u64, error: DiskError) {
        *self.armed.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Armed { call, error, skip });
    }

    /// How many calls were failed.
    fn met(&self) -> u64 {
        self.met.load(Ordering::SeqCst)
    }

    /// Whether this call fails.
    fn take(&self, call: Call) -> DiskResult<()> {
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        match armed.take() {
            Some(mut hit) if hit.call == call => {
                if hit.skip > 0 {
                    hit.skip -= 1;
                    *armed = Some(hit);
                    return Ok(());
                }
                self.met.fetch_add(1, Ordering::SeqCst);
                Err(hit.error)
            }
            other => {
                *armed = other;
                Ok(())
            }
        }
    }
}

/// A simulated disk whose next call of one kind fails, once.
struct Starved {
    inner: SimDisk,
    starve: Starve,
}

impl Disk for Starved {
    type File = SimFile;

    fn create(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.starve.take(Call::Create)?;
        let file = self.inner.create(path)?;
        self.starve.take(Call::CreateAfter)?;
        Ok(file)
    }
    fn open(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.starve.take(Call::Open)?;
        self.inner.open(path)
    }
    fn len(&self, file: SimFile) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: SimFile, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: SimFile, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.starve.take(Call::Read)?;
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: SimFile, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.starve.take(Call::Write)?;
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: SimFile) -> DiskResult<()> {
        self.inner.sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.starve.take(Call::Remove)?;
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl DurableDisk for Starved {
    fn close(&mut self, file: SimFile) {
        self.inner.close(file);
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
    fn confined(&self, path: &Path) -> DiskResult<()> {
        self.starve.take(Call::Confined)?;
        self.inner.confined(path)
    }
}

fn domain() -> (Domain<Starved>, Starve) {
    let starve = Starve::default();
    let disk = Starved {
        inner: SimDisk::standalone(DiskConfig::default(), Seed(11)),
        starve: starve.clone(),
    };
    (Domain::open(disk, "w").expect("a domain"), starve)
}

const POLICIES: [LatchPolicy; 2] = [LatchPolicy::SyncOnly, LatchPolicy::AnyError];

// obligation: O110-18 kind=production
#[test]
fn a_refused_open_latches_nothing_whatever_the_policy() {
    for policy in POLICIES {
        let (dom, starve) = domain();
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        let path = Path::new("w/f");
        let file = handle.create(path).expect("create");
        handle.close(file);

        starve.next(Call::Open, DiskError::Exhausted);
        assert_eq!(handle.open(path).err(), Some(DiskError::Exhausted));
        assert!(!dom.is_latched(), "{policy:?}: a refused open latched");
        let file = handle.open(path).expect("the open works again");
        handle.close(file);
    }
}

// obligation: O110-18 kind=production
#[test]
fn a_refused_existence_probe_latches_nothing_whatever_the_policy() {
    for policy in POLICIES {
        let (dom, starve) = domain();
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        let path = Path::new("w/f");
        let file = handle.create(path).expect("create");
        handle.close(file);

        starve.next(Call::Open, DiskError::Exhausted);
        assert_eq!(
            handle.open_if_exists(path).err(),
            Some(DiskError::Exhausted)
        );
        assert!(
            !dom.is_latched(),
            "{policy:?}: a refused open probe latched"
        );

        starve.next(Call::Remove, DiskError::Exhausted);
        assert_eq!(handle.remove_if_exists(path), Err(DiskError::Exhausted));
        assert!(
            !dom.is_latched(),
            "{policy:?}: a refused remove probe latched"
        );

        // the probes answer as before once the pressure is gone
        assert!(handle.open_if_exists(path).expect("a probe").is_some());
        assert_eq!(handle.remove_if_exists(path), Ok(()));
        assert!(handle.open_if_exists(path).expect("a probe").is_none());
        assert!(!dom.is_latched());
    }
}

// obligation: O110-18 kind=production
#[test]
fn a_refused_path_check_latches_nothing_whatever_the_policy() {
    for policy in POLICIES {
        let (dom, starve) = domain();
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        starve.next(Call::Confined, DiskError::Exhausted);
        assert_eq!(
            handle.create(Path::new("w/f")).err(),
            Some(DiskError::Exhausted)
        );
        assert!(
            !dom.is_latched(),
            "{policy:?}: a refused path check latched"
        );
        handle.create(Path::new("w/f")).expect("it works again");
    }
}

// obligation: O110-18 kind=production
#[test]
fn strict_handles_still_latch_on_writes_and_reads_and_probes_on_any_other_failure() {
    // the strict policy keeps latching on a failed write: the persistence outcome of a write is unknown
    let (dom, starve) = domain();
    let mut handle = dom.disk();
    handle.set_latch_policy(LatchPolicy::AnyError);
    let file = handle.create(Path::new("w/f")).expect("create");
    starve.next(Call::Write, DiskError::Exhausted);
    assert!(handle.write_all_at(file, 0, b"x").is_err());
    assert!(
        dom.is_latched(),
        "a refused write of a strict handle did not latch"
    );

    // and on any other failed call of it
    let (dom, starve) = domain();
    let mut handle = dom.disk();
    handle.set_latch_policy(LatchPolicy::AnyError);
    let file = handle.create(Path::new("w/f")).expect("create");
    handle.write_all_at(file, 0, b"x").expect("write");
    starve.next(Call::Read, DiskError::Exhausted);
    let mut buf = [0u8; 1];
    assert!(handle.read_exact_at(file, 0, &mut buf).is_err());
    assert!(
        dom.is_latched(),
        "a refused read of a strict handle did not latch"
    );

    // a probe that failed for another reason than a missing file or exhaustion latches, on any handle
    let (dom, starve) = domain();
    let mut handle = dom.disk();
    let file = handle.create(Path::new("w/f")).expect("create");
    handle.close(file);
    starve.next(Call::Open, DiskError::ReadFailed);
    assert_eq!(
        handle.open_if_exists(Path::new("w/f")).err(),
        Some(DiskError::ReadFailed)
    );
    assert!(dom.is_latched(), "a failed probe did not latch");
}

// obligation: O110-18 kind=production
#[test]
fn the_burned_number_probe_of_a_merge_latches_nothing_when_it_is_refused_for_resources() {
    let (dom, starve) = domain();
    let mut root = GenerationRoot::open(dom.disk(), "w").expect("a root");
    assert!(root.current().expect("an empty domain").is_none());

    // looking for the next free generation number opens the `BURNED-<n>` file: an existence probe
    starve.next(Call::Open, DiskError::Exhausted);
    let refused = root.merge_next(None, false).err();
    assert!(
        matches!(
            refused,
            Some(sp_durablefs::Error::Disk(DiskError::Exhausted))
        ),
        "{refused:?}"
    );
    assert!(!dom.is_latched(), "a refused probe latched the domain");

    // the root is still open: nothing is due, and nothing was written
    assert!(matches!(root.merge_next(None, false), Ok(None)));
    assert!(!dom.is_latched());
}

// obligation: O110-18 kind=production
#[test]
fn a_create_refused_before_it_made_an_entry_latches_nothing_whatever_the_policy() {
    for policy in POLICIES {
        let (dom, starve) = domain();
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        starve.next(Call::Create, DiskError::Exhausted);
        assert_eq!(
            handle.create(Path::new("w/f")).err(),
            Some(DiskError::Exhausted)
        );
        assert!(!dom.is_latched(), "{policy:?}: a refused create latched");
        let file = handle
            .create(Path::new("w/f"))
            .expect("the create works again");
        handle.close(file);
    }
}

// obligation: O110-18 kind=production
#[test]
fn a_create_that_reports_a_refusal_after_it_made_the_entry_is_an_unknown_outcome_and_latches() {
    for policy in POLICIES {
        let (dom, starve) = domain();
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        starve.next(Call::CreateAfter, DiskError::Exhausted);
        assert!(handle.create(Path::new("w/f")).is_err());
        assert!(
            dom.is_latched(),
            "{policy:?}: a create that left an entry did not latch"
        );
    }
}

/// A root whose manifest holds [`MANIFEST_FANOUT`] segments of one level: the next merge is due.
fn root_with_a_merge_due(dom: &Domain<Starved>) -> GenerationRoot<DomainDisk<Starved>> {
    let mut root = GenerationRoot::open(dom.disk(), "w").expect("a root");
    assert!(root.current().expect("an empty domain").is_none());
    for n in 1..=MANIFEST_FANOUT as u64 {
        root.stage_file(n, &format!("f{n}"), &[n as u8; 64])
            .expect("stage");
        let publication = Publication {
            cut: n,
            ..Publication::default()
        };
        root.commit(n, n.checked_sub(1).filter(|p| *p > 0), &publication)
            .expect("commit");
    }
    root
}

/// Refuses, in turn, the `n`-th call of kind `call` that a merge of the manifest makes, for `n = 0, 1, 2, ...`: no byte
/// reached a published file, and the merge is optional work, so the refusal is the retryable one, the domain is not
/// latched, the previous generation stays current, and the merge can be repeated (rulings R-34 and R-39).
fn sweep_merge(call: Call) {
    let live = MANIFEST_FANOUT as u64;
    for n in 0..200 {
        let (dom, starve) = domain();
        let mut root = root_with_a_merge_due(&dom);
        starve.after(call, n, DiskError::Exhausted);
        let merged = root.merge_manifest(live + 1, Some(live));
        let what = format!("{call:?} #{n}");
        if starve.met() == 0 {
            assert!(matches!(merged, Ok(Some(_))), "{what}: {merged:?}");
            // every earlier `n` met a refusal
            assert!(n >= 2, "only {n} calls of the merge were refused");
            return;
        }
        match merged {
            Err(sp_durablefs::Error::Disk(DiskError::Exhausted)) => {}
            other => panic!("{what}: the merge answered {other:?}"),
        }
        assert!(
            !dom.is_latched(),
            "{what}: a refused merge latched the domain"
        );
        assert_eq!(
            root.live_paths().map(|paths| paths.generation),
            Some(live),
            "{what}: the previous generation is not current"
        );
        let again = root
            .merge_manifest(live + 1, Some(live))
            .unwrap_or_else(|e| panic!("{what}: the repeated merge failed: {e:?}"));
        assert!(again.is_some(), "{what}: the repeated merge did nothing");
    }
    panic!("{call:?}: the merge still met a refusal after 200 calls");
}

// obligation: O110-18 kind=production
#[test]
fn a_merge_refused_at_any_open_latches_nothing_and_can_be_repeated() {
    sweep_merge(Call::Open);
}

// obligation: O110-18 kind=production
#[test]
fn a_merge_refused_at_any_create_latches_nothing_and_can_be_repeated() {
    sweep_merge(Call::Create);
}

// obligation: O110-18 kind=production
#[test]
fn a_create_that_fails_with_a_full_disk_latches_whatever_the_policy() {
    // `ENOSPC` is `DiskLost` on the disk seam and is not a refusal for resources: unlike `Exhausted` it latches, even
    // though no entry was made (ruling R-39, design section 7.1)
    for policy in POLICIES {
        let (dom, starve) = domain();
        let mut handle = dom.disk();
        handle.set_latch_policy(policy);
        starve.next(Call::Create, DiskError::DiskLost);
        assert_eq!(
            handle.create(Path::new("w/f")).err(),
            Some(DiskError::DiskLost)
        );
        assert!(
            dom.is_latched(),
            "{policy:?}: a create that failed for a full disk did not latch"
        );
    }
}

// obligation: O110-18 kind=production
#[test]
fn a_full_disk_at_any_create_of_a_publication_latches_the_domain() {
    // the root's own handle has the default policy: nothing but the create's own rule can latch it. Every create of a
    // staged file, a manifest, a root and a `CURRENT` replacement is failed in turn.
    for n in 0..200 {
        let (dom, starve) = domain();
        let mut root = GenerationRoot::open(dom.disk(), "w").expect("a root");
        assert!(root.current().expect("an empty domain").is_none());
        starve.after(Call::Create, n, DiskError::DiskLost);
        let publication = Publication {
            cut: 1,
            ..Publication::default()
        };
        let published = root
            .stage_file(1, "f1", &[1u8; 64])
            .and_then(|()| root.commit(1, None, &publication).map(|_| ()));
        let what = format!("create #{n}");
        if starve.met() == 0 {
            assert_eq!(published, Ok(()), "{what}");
            // every earlier `n` met a create: the staging, the manifest, the root and `CURRENT`
            assert!(n >= 4, "only {n} creates were failed");
            return;
        }
        assert!(published.is_err(), "{what}: the full disk was absorbed");
        assert!(
            dom.is_latched(),
            "{what}: a create that failed for a full disk did not latch the domain"
        );
    }
    panic!("the publication still met a create after 200 calls");
}

// obligation: O110-18 kind=production
#[test]
fn a_full_disk_at_any_create_of_a_merge_latches_the_domain() {
    let live = MANIFEST_FANOUT as u64;
    for n in 0..200 {
        let (dom, starve) = domain();
        let mut root = root_with_a_merge_due(&dom);
        starve.after(Call::Create, n, DiskError::DiskLost);
        let merged = root.merge_manifest(live + 1, Some(live));
        let what = format!("create #{n}");
        if starve.met() == 0 {
            assert!(matches!(merged, Ok(Some(_))), "{what}: {merged:?}");
            assert!(n >= 2, "only {n} creates of the merge were failed");
            return;
        }
        assert!(merged.is_err(), "{what}: the full disk was absorbed");
        assert!(
            dom.is_latched(),
            "{what}: a create of a merge that failed for a full disk did not latch the domain"
        );
    }
    panic!("the merge still met a create after 200 calls");
}
