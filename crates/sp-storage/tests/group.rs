//! The owner object of a group's WAL: one handle, single owner, store-wide latch (controller rulings R-13 to R-15),
//! built like `sp_durablefs::GenerationRoot` and checked the way `crates/sp-durablefs/tests/api.rs` checks it.

mod common;

use std::fs;
use std::path::Path;

use common::{Ctl, Gate};
use sp_durablefs::{Domain, DomainDisk, DurableDisk, Error, GenerationRoot, Publication};
use sp_sim::{DiskConfig, Seed, SimDisk};
use sp_storage::wal::{GroupConfig, GroupError, GroupWal, HardState, Input, Status, WalEvent};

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

    // Every public function is known: adding one means reviewing it against the rule below.
    let mut names: Vec<&str> = signatures.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    let mut expected = vec![
        "acknowledge_uncertain",
        "append",
        "certified_hard_state",
        "certified_upto",
        "create",
        "dir",
        "into_disk",
        "open",
        "open_with_crash",
        "read_frame",
        "recover",
        "status",
    ];
    expected.sort_unstable();
    assert_eq!(names, expected, "a public function was added or removed");

    for (name, signature) in &signatures {
        let params = parameters(signature);
        let takes_self = words(params).first() == Some(&"self") || params.contains("self");
        let mentions_disk = words(params)
            .iter()
            .any(|w| matches!(*w, "disk" | "Path" | "PathBuf" | "dir"));
        if name == "open" || name == "open_with_crash" {
            // The opener is the one place a disk and a directory come in, and it takes both, with the lock.
            assert!(!takes_self, "{name} is an associated function");
            assert!(mentions_disk, "{name} must take the disk and the directory");
        } else {
            assert!(takes_self, "{name} must be a method of the owner");
            assert!(
                !mentions_disk,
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

/// The domain `w` on `disk` and the WAL of the group `w/g` opened on it.
fn open_group<D: DurableDisk>(disk: D) -> (Domain<D>, GroupWal<DomainDisk<D>>) {
    let domain = Domain::open(disk, "w").unwrap_or_else(|e| panic!("domain: {e}"));
    let group =
        GroupWal::open(domain.disk(), "w/g", config()).unwrap_or_else(|e| panic!("group: {e}"));
    (domain, group)
}

// obligation: I-wal-1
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
        // One owner per WAL: a second owner of the same WAL fails, another WAL of the domain opens.
        let first = GroupWal::open(domain.disk(), "w/g", config()).expect("first open");
        assert!(matches!(
            GroupWal::open(domain.disk(), "w/g", config()),
            Err(GroupError::Owned)
        ));
        assert!(GroupWal::open(domain.disk(), "w/h", config()).is_ok());
        // The WAL takes no lock file of its own: the domain's lock is the one.
        assert!(!root.join("w/g/LOCK").exists());
        // The lock is released with the object.
        drop(first);
        assert!(GroupWal::open(domain.disk(), "w/g", config()).is_ok());
        drop(domain);
        let _ = fs::remove_dir_all(&root);
    }
}

// obligation: I-wal-2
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

        // Every later call of the object refuses, whichever it is.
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

        // The marker was written into the domain directory, best effort; a restart refuses until the
        // acknowledgement.
        assert!(
            ctl.log().iter().any(|l| l.contains("w/UNCERTAIN")),
            "{at}: no marker"
        );
        drop(group);
        let disk = domain.into_disk().ok().expect("the only owner");
        let (domain, mut group) = open_group(disk);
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

        // After the acknowledgement a recovery returns everything that was certified, and the group works again.
        group.acknowledge_uncertain().expect("acknowledge");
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
        let root = GenerationRoot::open(domain.disk(), "w", "w").expect("root");
        let group = GroupWal::open(domain.disk(), "w/g", config()).expect("group");
        (domain, root, group)
    };

    // The WAL fails: the generation root refuses too.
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

    // The generation root fails (a failed sync while it commits): the WAL refuses too.
    let mut found = false;
    for failing in 0..12usize {
        let ctl = Ctl::new();
        let (domain, mut root, mut group) = open_both(&ctl);
        group.create(0, 0, HardState::default()).expect("create");
        root.current().expect("current");
        root.stage_file(1, "seg", &[1u8; 100]).expect("stage");
        ctl.begin_failing(failing);
        let _ = root.commit(1, None, &Publication::default());
        if !domain.is_latched() {
            continue;
        }
        found = true;
        assert!(
            matches!(group.append(vec![e(1, 1)]), Err(GroupError::Latched(_))),
            "operation {failing}: the WAL served after the root latched the domain"
        );
    }
    assert!(found, "no failing operation latched the root");
}
