//! The owner object of a group's WAL: one handle, one owner per write domain, one latch, one acknowledgement
//! (controller rulings R-13 to R-18), built like `sp_durablefs::GenerationRoot` and checked the way
//! `crates/sp-durablefs/tests/api.rs` checks it.

mod common;

use std::fs;
use std::path::Path;

use common::{Ctl, Gate, drive_until, open_wal, paths};
use sp_durablefs::{
    Domain, DomainDisk, DurableDisk, Error, GenerationRoot, Member, MemberGate, NoCrash,
    Publication,
};
use sp_sim::{CrashPolicy, Disk, DiskConfig, DiskError, Seed, SimDisk};
use sp_storage::wal::{
    CoreConfig, CreateParams, GroupConfig, GroupError, GroupWal, HardState, Input, Status, WalCore,
    WalDriver, WalEvent, create,
};

/// `T: Clone` makes `T::some_item` ambiguous, which is a compile error: the owner lock cannot be duplicated.
trait AmbiguousIfClone<A> {
    fn some_item() {}
}
impl<T> AmbiguousIfClone<()> for T {}
impl<T: Clone> AmbiguousIfClone<u8> for T {}

/// The signature of every `pub fn` of a source file: (name, text from `pub fn` up to its body or `;`).
fn public_signatures(source: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("pub fn ") {
        let after = &rest[at + "pub fn ".len()..];
        let end = after.find(['{', ';']).unwrap_or(after.len());
        let signature = &after[..end];
        let name: String = signature
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        out.push((name, signature.to_owned()));
        rest = &after[end..];
    }
    out
}

/// The text between the parentheses of the parameter list.
fn parameters(signature: &str) -> &str {
    let open = signature.find('(').expect("a parameter list");
    let mut depth = 0usize;
    for (i, c) in signature[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &signature[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    panic!("an unclosed parameter list in {signature:?}");
}

fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

// obligation: I-wal-1
#[test]
fn no_public_function_of_the_group_wal_takes_a_disk_or_a_path_after_open() {
    let source = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wal/group.rs"))
        .expect("read group.rs");
    let signatures = public_signatures(&source);

    // Every public function is known: adding one means reviewing it against the rule below. There is no
    // acknowledgement here: the domain has the only one.
    let mut names: Vec<&str> = signatures.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    let mut expected = vec![
        "append",
        "certified_hard_state",
        "certified_upto",
        "create",
        "dir",
        "into_disk",
        "log_index",
        "open",
        "open_with_crash",
        "read_frame",
        "recover",
        "status",
        "truncate_and_append",
    ];
    expected.sort_unstable();
    assert_eq!(names, expected, "a public function was added or removed");

    for (name, signature) in &signatures {
        let params = parameters(signature);
        let takes_self = words(params).first() == Some(&"self") || params.contains("self");
        let w = words(params);
        let mentions_path = w.iter().any(|w| matches!(*w, "Path" | "PathBuf" | "dir"));
        if name == "open" || name == "open_with_crash" {
            // The opener takes the domain's handle and ONE child name: no path comes in.
            assert!(!takes_self, "{name} is an associated function");
            assert!(w.contains(&"disk"), "{name} must take the domain handle");
            assert!(w.contains(&"child"), "{name} must take a child name");
            assert!(!mentions_path, "{name} takes a path: {signature}");
        } else {
            assert!(takes_self, "{name} must be a method of the owner");
            assert!(
                !w.contains(&"disk") && !mentions_path,
                "{name} takes a disk or a path next to the owner: {signature}"
            );
        }
    }
}

// obligation: I-wal-1
#[test]
fn a_group_wal_cannot_be_cloned_so_the_owner_lock_cannot_be_duplicated() {
    // Does not compile if `GroupWal` is `Clone`.
    let _ = <GroupWal<DomainDisk<SimDisk>> as AmbiguousIfClone<_>>::some_item;
}

fn config() -> GroupConfig {
    GroupConfig {
        group: 7,
        generation: 3,
        incarnation: 1,
        segment_bytes: 16 * 4096,
    }
}

/// The child of the domain `w` whose directory is `common::paths()`.
const CHILD: &str = "wal-3";

fn e(index: u64, tag: u8) -> Input {
    Input::Entry {
        index,
        term: 1,
        payload: vec![tag; 100],
    }
}

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::standalone(DiskConfig::default(), Seed(seed))
}

/// The domain `w` on `disk` and the WAL of the group `w/wal-3` opened on it.
fn open_group<D: DurableDisk>(disk: D) -> (Domain<D>, GroupWal<DomainDisk<D>>) {
    let domain = Domain::open(disk, "w").unwrap_or_else(|e| panic!("domain: {e}"));
    let group =
        GroupWal::open(domain.disk(), CHILD, config()).unwrap_or_else(|e| panic!("group: {e}"));
    (domain, group)
}

// obligation: I-wal-1, I-wal-4
#[test]
fn a_second_opener_of_a_group_fails_at_once() {
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::LinuxDisk;
        let root = common::scratch("group-owner");
        let domain = Domain::open(LinuxDisk::new(&root).expect("disk"), "w").expect("domain");
        // One lifetime lock per domain: a second domain opener, with any disk, fails at once.
        assert!(matches!(
            Domain::open(LinuxDisk::new(&root).expect("disk"), "w").map(|_| ()),
            Err(Error::Owned)
        ));
        // A domain rooted inside a live domain, or around it, is refused too: it could share member paths.
        assert!(matches!(
            Domain::open(LinuxDisk::new(&root).expect("disk"), "w/wal-3").map(|_| ()),
            Err(Error::Owned)
        ));
        // One owner per WAL: a second owner of the same WAL fails, another WAL of the domain opens.
        let first = GroupWal::open(domain.disk(), CHILD, config()).expect("first open");
        assert!(matches!(
            GroupWal::open(domain.disk(), CHILD, config()),
            Err(GroupError::Owned)
        ));
        assert!(GroupWal::open(domain.disk(), "wal-4", config()).is_ok());
        // The WAL takes no lock file of its own: the domain's lock is the one.
        assert!(!root.join("w/wal-3/LOCK").exists());
        // The lock is released with the object.
        drop(first);
        assert!(GroupWal::open(domain.disk(), CHILD, config()).is_ok());
        drop(domain);
        let _ = fs::remove_dir_all(&root);
    }
}

// obligation: I-wal-4
#[test]
fn a_member_cannot_name_a_directory_outside_its_domain() {
    let domain = Domain::open(sim_disk(1), "w").expect("domain");
    // A child is one validated level: no separator, no `..`, no absolute path, no name the generation root uses.
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "/abs",
        "../w",
        "wal-3/..",
        "wal-3/",
        "wal\\3",
        "wal 3",
        "CURRENT",
        "UNCERTAIN",
        "VERIFIED",
        "LOCK",
        "staging",
        "root-1",
        "gen-1",
        "BURNED-1",
        "wal\0",
    ] {
        assert!(
            matches!(
                GroupWal::open(domain.disk(), bad, config()),
                Err(GroupError::ChildName(_))
            ),
            "{bad:?} was accepted"
        );
    }
    // The root of a domain is relative, made of normal components, and not empty.
    for bad in ["", ".", "..", "../x", "a/../b", "/abs"] {
        let refused = Domain::open(sim_disk(2), bad).map(|_| ());
        assert!(
            matches!(refused, Err(Error::Disk(DiskError::InvalidPath))),
            "the domain root {bad:?} was accepted: {refused:?}"
        );
    }
    // The handle itself refuses every path that is not under the root, whatever opened it.
    let mut handle = domain.disk();
    for outside in ["other/f", "w/../x", "wx/f", "/w/f", "f"] {
        assert_eq!(
            handle.create(Path::new(outside)),
            Err(DiskError::InvalidPath),
            "{outside:?}"
        );
    }
    let file = handle
        .create(Path::new("w/inside"))
        .expect("a path under the root");
    handle.close(file);
    // Two spellings of one child take one lock: the second owner fails at once.
    let first = GroupWal::open(domain.disk(), CHILD, config()).expect("open");
    assert!(matches!(
        GroupWal::open(domain.disk(), CHILD, config()),
        Err(GroupError::Owned)
    ));
    drop(first);
}

// obligation: I-wal-5
#[test]
fn a_sync_failure_latches_the_domain_for_every_handle_before_the_error_is_returned() {
    let ctl = Ctl::new();
    let domain = Domain::open(Gate::new(sim_disk(3), &ctl), "w").expect("domain");
    let mut a = domain.disk();
    let mut b = domain.disk();
    let file = a.create(Path::new("w/f")).expect("create");
    ctl.begin_failing(0);
    // The failing sync of one handle...
    assert_eq!(a.sync_data(file), Err(DiskError::SyncFailed));
    // ...has already latched the domain when the error comes back: another handle cannot slip an operation in.
    assert!(domain.is_latched());
    assert_eq!(b.gate(), MemberGate::Latched);
    assert_eq!(
        b.create(Path::new("w/g")).map(|_| ()),
        Err(DiskError::Latched)
    );
    let other = b.sync_dir(Path::new("w"));
    assert_eq!(
        other,
        Err(DiskError::Latched),
        "no sync completes after the latch"
    );
    // The marker was written at the domain root on the restricted path.
    assert!(
        ctl.log().iter().any(|l| l.contains("w/UNCERTAIN")),
        "{:?}",
        ctl.log()
    );
    // A failed acknowledgement leaves the latch in place.
    ctl.begin_failing(0);
    assert!(domain.acknowledge_uncertain().is_err());
    assert!(
        domain.is_latched(),
        "the latch survives a failed acknowledgement"
    );
    assert_eq!(b.gate(), MemberGate::Latched);
    ctl.begin(usize::MAX);
    domain.acknowledge_uncertain().expect("acknowledge");
    assert!(!domain.is_latched());
    // Handles made before the acknowledgement stay revoked; a new one works.
    assert_eq!(b.gate(), MemberGate::Stale);
    assert_eq!(
        b.create(Path::new("w/g")).map(|_| ()),
        Err(DiskError::Latched)
    );
    let mut fresh = domain.disk();
    assert_eq!(fresh.gate(), MemberGate::Ready);
    let g = fresh
        .create(Path::new("w/g"))
        .expect("a fresh handle works");
    fresh.close(g);
}

// obligation: I-wal-2, I-wal-5
#[test]
fn a_failed_sync_latches_the_whole_group_and_a_reopen_needs_the_acknowledgement() {
    // Operations of the second append: write (0), sync (1), write_frontier (2), sync_frontier (3).
    for failing in 0..4usize {
        let at = format!("failing operation {failing} of the second append");
        let ctl = Ctl::new();
        let (domain, mut group) = open_group(Gate::new(sim_disk(1), &ctl));
        group.create(0, 0, HardState::default()).expect("create");
        let (_, events) = group.append(vec![e(1, 1)]).expect("append");
        let first = match events.as_slice() {
            [WalEvent::Certified { frames, .. }] => frames.clone(),
            other => panic!("{at}: {other:?}"),
        };

        ctl.begin_failing(failing);
        // A failed flush is an error, not an event next to a success.
        let latch = match group.append(vec![e(2, 2)]) {
            Err(GroupError::Latched(latch)) => latch,
            other => panic!("{at}: {other:?}"),
        };
        assert!(domain.is_latched(), "{at}: the domain is latched");

        // Every later call of the object refuses, whichever it is, cached state included.
        assert!(
            matches!(group.append(vec![e(2, 2)]), Err(GroupError::Latched(l)) if l == latch),
            "{at}"
        );
        assert!(
            matches!(
                group.read_frame(&first[0].locator),
                Err(GroupError::Latched(_))
            ),
            "{at}"
        );
        assert!(
            matches!(group.certified_upto(), Err(GroupError::Latched(_))),
            "{at}"
        );
        assert!(
            matches!(group.certified_hard_state(), Err(GroupError::Latched(_))),
            "{at}"
        );
        assert!(
            matches!(
                group.create(0, 0, HardState::default()),
                Err(GroupError::Latched(_))
            ),
            "{at}"
        );
        assert!(
            matches!(group.recover(), Err(GroupError::Latched(_))),
            "{at}"
        );
        assert_eq!(
            group.status().expect("status"),
            Status::Latched(latch.clone()),
            "{at}"
        );

        // The marker was written into the domain directory, best effort. A restart (a new domain over the same
        // disk, after this one let go of it) finds the domain latched and refuses until the acknowledgement.
        assert!(
            ctl.log().iter().any(|l| l.contains("w/UNCERTAIN")),
            "{at}: no marker"
        );
        drop(group);
        let disk = domain.into_disk().ok().expect("the only owner");
        let (domain, mut group) = open_group(disk);
        assert!(domain.is_latched(), "{at}: a marked domain opens latched");
        assert!(
            matches!(group.recover(), Err(GroupError::NeedsAcknowledgement)),
            "{at}"
        );
        assert!(
            matches!(
                group.create(0, 0, HardState::default()),
                Err(GroupError::NeedsAcknowledgement)
            ),
            "{at}"
        );
        assert!(
            matches!(
                group.append(vec![e(2, 2)]),
                Err(GroupError::NeedsAcknowledgement)
            ),
            "{at}"
        );
        assert!(
            matches!(
                group.certified_upto(),
                Err(GroupError::NeedsAcknowledgement)
            ),
            "{at}"
        );

        // After the domain's acknowledgement the object that was open before it is revoked, a new one recovers
        // everything that was certified, and the group works again.
        domain.acknowledge_uncertain().expect("acknowledge");
        assert!(
            matches!(group.certified_upto(), Err(GroupError::Revoked)),
            "{at}"
        );
        assert!(matches!(group.status(), Err(GroupError::Revoked)), "{at}");
        assert!(
            matches!(group.append(vec![e(2, 2)]), Err(GroupError::Revoked)),
            "{at}"
        );
        drop(group);
        let mut group = GroupWal::open(domain.disk(), CHILD, config()).expect("open again");
        let recovered = group.recover().unwrap_or_else(|e| panic!("{at}: {e}"));
        assert!(
            recovered.proven.frames >= first.len() as u64,
            "{at}: a certified frame was lost"
        );
        let got = group
            .read_frame(&first[0].locator)
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(got.payload, vec![1u8; 100], "{at}");
        let next = recovered.proven.last_index + 1;
        let (_, events) = group
            .append(vec![e(next, 9)])
            .expect("append after recovery");
        assert!(
            matches!(events.as_slice(), [WalEvent::Certified { .. }]),
            "{at}"
        );
        drop(group);
        drop(domain);
    }
}

// obligation: I-wal-3
#[test]
fn a_failure_in_the_generation_root_latches_the_wal_and_the_other_way_round() {
    let open_both = |ctl: &Ctl| {
        let domain = Domain::open(Gate::new(sim_disk(5), ctl), "w").expect("domain");
        let root = GenerationRoot::open(domain.disk(), "w").expect("root");
        let group = GroupWal::open(domain.disk(), CHILD, config()).expect("group");
        (domain, root, group)
    };

    // The WAL fails: the generation root refuses too, and so does every cached report of the WAL's siblings.
    let ctl = Ctl::new();
    let (domain, mut root, mut group) = open_both(&ctl);
    group.create(0, 0, HardState::default()).expect("create");
    root.current().expect("current");
    ctl.begin_failing(1);
    assert!(matches!(
        group.append(vec![e(1, 1)]),
        Err(GroupError::Latched(_))
    ));
    assert!(domain.is_latched());
    assert!(
        root.current().is_err(),
        "the root served after the WAL latched the domain"
    );
    assert!(
        root.stage_file(1, "seg", &[1u8; 100]).is_err(),
        "the root staged after the WAL latched the domain"
    );

    // The generation root fails (a failed sync while it commits): the WAL refuses too, cached reports included.
    let mut found = false;
    for failing in 0..12usize {
        let ctl = Ctl::new();
        let (domain, mut root, mut group) = open_both(&ctl);
        group.create(0, 0, HardState::default()).expect("create");
        group.append(vec![e(1, 1)]).expect("a certified batch");
        root.current().expect("current");
        root.stage_file(1, "seg", &[1u8; 100]).expect("stage");
        ctl.begin_failing(failing);
        let _ = root.commit(1, None, &Publication::default());
        if !domain.is_latched() {
            continue;
        }
        found = true;
        let at = format!("operation {failing}");
        assert!(
            matches!(group.append(vec![e(2, 1)]), Err(GroupError::DomainLatched)),
            "{at}: the WAL served after the root latched the domain"
        );
        assert!(
            matches!(group.certified_upto(), Err(GroupError::DomainLatched)),
            "{at}: a cached certified locator was reported after the latch"
        );
        assert!(
            matches!(group.certified_hard_state(), Err(GroupError::DomainLatched)),
            "{at}"
        );
        assert!(
            matches!(group.status(), Err(GroupError::DomainLatched)),
            "{at}"
        );
    }
    assert!(found, "no failing operation latched the root");
}

// obligation: I-wal-5
#[test]
fn the_acknowledgement_of_the_domain_cleans_up_the_generation_root_whoever_latched() {
    // A WAL failure latches the domain while the generation root has an unpublished stage and a verified-set record;
    // the one acknowledgement abandons the stage and removes the record before it removes the marker.
    let ctl = Ctl::new();
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::LinuxDisk;
        let root_dir = common::scratch("group-cleanup");
        let disk = Gate::new(LinuxDisk::new(&root_dir).expect("disk"), &ctl);
        let domain = Domain::open(disk, "w").expect("domain");
        let mut root = GenerationRoot::open(domain.disk(), "w").expect("root");
        let mut group = GroupWal::open(domain.disk(), CHILD, config()).expect("group");
        group.create(0, 0, HardState::default()).expect("create");
        root.current().expect("current");
        root.stage_file(1, "seg", &[1u8; 100]).expect("stage");
        root.commit(1, None, &Publication::default())
            .expect("commit");
        root.stage_file(2, "seg", &[2u8; 100])
            .expect("an unpublished stage");
        group.append(vec![e(1, 1)]).expect("a certified batch");
        // The next sync of the WAL fails.
        ctl.begin_failing(1);
        assert!(group.append(vec![e(2, 1)]).is_err());
        assert!(domain.is_latched());
        drop(group);
        drop(root);
        let disk = domain.into_disk().ok().expect("the only owner");
        let stage = format!("gen-{:020}", 2);
        assert_eq!(
            disk.list(&Path::new("w").join(&stage)).expect("list"),
            vec!["seg".to_owned()],
            "the unpublished stage is on disk before the acknowledgement"
        );
        // A fresh open: the marker keeps the domain latched; the acknowledgement does the cleanup.
        let domain = Domain::open(disk, "w").expect("domain");
        assert!(domain.is_latched());
        domain.acknowledge_uncertain().expect("acknowledge");
        let disk = domain.into_disk().ok().expect("the only owner");
        let left = disk.list(&Path::new("w").join(&stage)).expect("list");
        assert!(
            left.is_empty(),
            "an unpublished generation survived the acknowledgement: {left:?}"
        );
        let files = disk.list(Path::new("w")).expect("list");
        assert!(
            !files.contains(&"UNCERTAIN".to_owned()) && !files.contains(&"VERIFIED".to_owned()),
            "{files:?}"
        );
        let _ = fs::remove_dir_all(&root_dir);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ctl;
}

// obligation: I-wal-6
#[test]
fn recovery_after_a_process_restart_syncs_what_it_certifies_before_exposing_it() {
    // A process died after a frontier write and before its sync: the valid newer slot, and the frame it names, are
    // visible (page cache) but not durable. The restart is not a power loss: the unsynced data is still visible.
    let mut disk = sim_disk(11);
    let proven = create(
        &mut disk,
        &paths(),
        &CreateParams {
            group: 7,
            generation: 3,
            base_index: 0,
            base_term: 0,
            hard_state: HardState::default(),
        },
    )
    .expect("create");
    let mut core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 4096,
        },
        &proven,
    );
    let mut driver = WalDriver::new(paths(), NoCrash);
    let (_, actions) = core
        .append(vec![Input::Entry {
            index: 1,
            term: 1,
            payload: vec![1u8; 100],
        }])
        .expect("append");
    let events = driver.drain(&mut disk, &mut core, actions);
    assert!(matches!(events.as_slice(), [WalEvent::Certified { .. }]));
    let (_, actions) = core
        .append(vec![Input::Entry {
            index: 2,
            term: 1,
            payload: vec![2u8; 100],
        }])
        .expect("append");
    let (events, stopped) = drive_until(&mut driver, &mut disk, &mut core, actions, &|a| {
        matches!(a, sp_storage::wal::Action::SyncFrontier { .. })
    });
    assert!(
        events.is_empty() && stopped.is_some(),
        "the frontier is written, not synced"
    );
    driver.close(&mut disk);

    // The restart: no crash, everything written is still visible. Recovery proves the newer slot.
    let (domain, mut group) = open_group(disk);
    let recovered = group.recover().expect("recover");
    assert_eq!(
        recovered.proven.frames, 2,
        "the newer slot is the proven prefix"
    );
    assert_eq!(group.certified_upto().expect("certified").index, 2);
    drop(group);

    // A power loss now loses everything not synced: the barrier made the certified prefix durable first.
    let mut disk = domain.into_disk().ok().expect("the only owner");
    disk.crash(CrashPolicy::Lose);
    let after = open_wal(&mut disk).expect("open after the power loss");
    assert_eq!(
        after.proven.frames, 2,
        "recovery certified a frame that the power loss then took back"
    );
}

// obligation: I-wal-6
#[test]
fn a_barrier_failure_latches_and_certifies_nothing() {
    // The barrier is the first thing recovery does that can fail with a sync error on cached data.
    let mut fails = false;
    for failing in 0..64usize {
        let ctl = Ctl::new();
        let (domain, mut group) = open_group(Gate::new(sim_disk(13), &ctl));
        group.create(0, 0, HardState::default()).expect("create");
        group.append(vec![e(1, 1)]).expect("append");
        drop(group);
        let disk = domain.into_disk().ok().expect("the only owner");
        let (domain, mut group) = open_group(disk);
        ctl.begin_failing(failing);
        match group.recover() {
            Ok(_) => {}
            Err(GroupError::Disk(DiskError::SyncFailed)) => {
                fails = true;
                assert!(domain.is_latched(), "operation {failing}");
                assert!(
                    matches!(group.certified_upto(), Err(GroupError::Latched(_))),
                    "operation {failing}: a locator was exposed after a failed barrier"
                );
            }
            Err(other) => panic!("operation {failing}: {other:?}"),
        }
    }
    assert!(fails, "no operation of the recovery was a failing sync");
}

/// A crash-point hook that lets a sibling handle latch the domain when the named point is hit: the failure that
/// arrives between the last sync of an operation and the moment it reports its result.
struct LatchAt {
    point: &'static str,
    sibling: std::cell::RefCell<DomainDisk<SimDisk>>,
    fired: std::cell::Cell<bool>,
}

impl sp_durablefs::CrashPoints for LatchAt {
    fn hit(&self, point: &'static str) {
        if point == self.point && !self.fired.replace(true) {
            self.sibling
                .borrow_mut()
                .latch_domain("a sibling latched the domain");
        }
    }
}

// obligation: I-wal-10
#[test]
fn a_latch_raised_while_an_append_completes_certifies_nothing() {
    let domain = Domain::open(sim_disk(21), "w").expect("domain");
    let hook = LatchAt {
        point: "frontier_synced",
        sibling: std::cell::RefCell::new(domain.disk()),
        fired: std::cell::Cell::new(false),
    };
    let mut group = GroupWal::open_with_crash(domain.disk(), CHILD, config(), hook).expect("open");
    group.create(0, 0, HardState::default()).expect("create");
    // The last sync of the append succeeds; then a sibling latches the domain, before the append returns.
    let result = group.append(vec![e(1, 1)]);
    assert!(
        matches!(result, Err(GroupError::DomainLatched)),
        "an append reported certified frames after the domain was latched: {result:?}"
    );
    assert!(domain.is_latched());
    assert!(matches!(
        group.certified_upto(),
        Err(GroupError::DomainLatched)
    ));
    assert!(matches!(
        group.certified_hard_state(),
        Err(GroupError::DomainLatched)
    ));
}

// obligation: I-wal-10
#[test]
fn a_latch_raised_while_a_recovery_completes_certifies_nothing() {
    let domain = Domain::open(sim_disk(22), "w").expect("domain");
    {
        let mut first = GroupWal::open(domain.disk(), CHILD, config()).expect("open");
        first.create(0, 0, HardState::default()).expect("create");
        first.append(vec![e(1, 1)]).expect("append");
    }
    let hook = LatchAt {
        point: "recover_barrier_synced",
        sibling: std::cell::RefCell::new(domain.disk()),
        fired: std::cell::Cell::new(false),
    };
    let mut group = GroupWal::open_with_crash(domain.disk(), CHILD, config(), hook).expect("open");
    // The barrier's last sync succeeds; then a sibling latches the domain, before the recovery installs its result.
    let result = group.recover().map(|r| r.proven.frames);
    assert!(
        matches!(result, Err(GroupError::DomainLatched)),
        "a recovery reported a certified prefix after the domain was latched: {result:?}"
    );
    assert!(matches!(
        group.certified_upto(),
        Err(GroupError::DomainLatched)
    ));
}

// obligation: I-wal-9
#[test]
fn a_failed_acknowledgement_on_a_healthy_domain_latches_it() {
    let mut failed = 0;
    for failing in 0..8usize {
        let ctl = Ctl::new();
        let domain = Domain::open(Gate::new(sim_disk(23), &ctl), "w").expect("domain");
        let member = domain.disk();
        assert!(!domain.is_latched());
        ctl.begin_failing(failing);
        if domain.acknowledge_uncertain().is_err() {
            failed += 1;
            assert!(
                domain.is_latched(),
                "operation {failing}: a failed acknowledgement left a healthy domain open for service"
            );
            assert_eq!(member.gate(), MemberGate::Latched, "operation {failing}");
        }
    }
    assert!(failed > 0, "no operation of the acknowledgement failed");
}

// obligation: I-wal-8
#[test]
fn a_symlinked_child_cannot_open_the_same_wal_under_another_name() {
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::LinuxDisk;
        let root = common::scratch("group-symlink");
        let domain = Domain::open(LinuxDisk::new(&root).expect("disk"), "w").expect("domain");
        {
            let mut first = GroupWal::open(domain.disk(), CHILD, config()).expect("open");
            first.create(0, 0, HardState::default()).expect("create");
        }
        // A second child name that is a link to the first one's directory, and one that is a link out of the domain.
        std::os::unix::fs::symlink(root.join("w/wal-3"), root.join("w/wal-4")).expect("link");
        let outside = common::scratch("group-symlink-outside");
        std::os::unix::fs::symlink(&outside, root.join("w/wal-5")).expect("link out");
        for child in ["wal-4", "wal-5"] {
            let opened = GroupWal::open(domain.disk(), child, config()).map(|_| ());
            assert!(
                matches!(opened, Err(GroupError::Disk(DiskError::InvalidPath))),
                "{child}: a symbolic link was followed: {opened:?}"
            );
        }
        // And through the handle itself.
        let mut handle = domain.disk();
        assert_eq!(
            handle.open(Path::new("w/wal-4/frontier")),
            Err(DiskError::InvalidPath)
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
