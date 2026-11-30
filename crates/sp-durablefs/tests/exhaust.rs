//! Row `O110-18` (ruling R-34): running out of descriptors or memory is not an unknown persistence outcome. A refused
//! open, a refused existence probe and a refused path check changed nothing on the medium, so none of them latches the
//! write domain (ruling R-14 latches on the uncertainty of a sync or a write), whatever the policy of the handle. A
//! write of a strict handle still latches, and so does every other failure of a probe.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use sp_durablefs::{Domain, DurableDisk, GenerationRoot, LatchPolicy, Member, Owner};
use sp_sim::{Disk, DiskConfig, DiskError, DiskResult, Seed, SimDisk, SimFile};

/// The call that the next failure is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Open,
    Remove,
    Write,
    Confined,
    Read,
}

/// The control of a [`Starved`] disk: the next call of one kind fails with the given error.
#[derive(Clone, Default)]
struct Starve(Arc<Mutex<Option<(Call, DiskError)>>>);

impl Starve {
    fn next(&self, call: Call, error: DiskError) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((call, error));
    }

    fn take(&self, call: Call) -> DiskResult<()> {
        let mut armed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match armed.take() {
            Some((armed_call, error)) if armed_call == call => Err(error),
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
        self.inner.create(path)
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
