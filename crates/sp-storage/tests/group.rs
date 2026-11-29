//! The owner object of a group's WAL: one handle, single owner, store-wide latch (controller rulings R-13 to R-15),
//! built like `sp_durablefs::GenerationRoot` and checked the way `crates/sp-durablefs/tests/api.rs` checks it.

mod common;

use std::fs;
use std::path::Path;

use common::{Ctl, Gate};
use sp_durablefs::UNCERTAIN_FILE;
use sp_sim::{Disk, DiskConfig, Seed, SimDisk};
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
    let _ = <GroupWal<SimDisk> as AmbiguousIfClone<_>>::some_item;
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

// obligation: I-wal-1
#[test]
fn a_second_opener_of_a_group_fails_at_once() {
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::LinuxDisk;
        let root = common::scratch("group-owner");
        let first = GroupWal::open(LinuxDisk::new(&root).expect("disk"), "w/g", config())
            .unwrap_or_else(|e| panic!("first open: {e}"));
        match GroupWal::open(LinuxDisk::new(&root).expect("disk"), "w/g", config()) {
            Err(GroupError::Owned) => {}
            Err(other) => panic!("a second opener got {other}"),
            Ok(_) => panic!("a second opener got the group while the first owns it"),
        }
        // The lock is released with the object.
        drop(first.into_disk());
        assert!(GroupWal::open(LinuxDisk::new(&root).expect("disk"), "w/g", config()).is_ok());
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
        let mut group =
            GroupWal::open(Gate::new(sim_disk(1), &ctl), "w/g", config()).expect("open");
        group.create(0, 0, HardState::default()).expect("create");
        let (_, events) = group.append(vec![e(1, 1)]).expect("append");
        let first = match events.as_slice() {
            [WalEvent::Certified { frames, .. }] => frames.clone(),
            other => panic!("{at}: {other:?}"),
        };

        ctl.begin_failing(failing);
        let (_, events) = group
            .append(vec![e(2, 2)])
            .expect("append reports the latch");
        let latch = match events.as_slice() {
            [WalEvent::Latched(latch)] => latch.clone(),
            other => panic!("{at}: {other:?}"),
        };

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

        // The marker was written, best effort; a later open refuses until the acknowledgement.
        let dir = group.dir().to_path_buf();
        let disk = group.into_disk();
        assert!(
            disk.list(&dir)
                .expect("list")
                .contains(&UNCERTAIN_FILE.to_owned()),
            "{at}: no marker"
        );
        let mut group = GroupWal::open(disk, &dir, config()).expect("open of a marked directory");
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
        let mut disk = group.into_disk();
        assert!(
            !disk
                .list(&dir)
                .expect("list")
                .contains(&UNCERTAIN_FILE.to_owned()),
            "{at}"
        );
        let again = sp_storage::wal::open(&mut disk, &sp_storage::wal::WalPaths::new(&dir), 7, 3)
            .expect("open");
        assert_eq!(again.proven.last_index, next, "{at}");
    }
}
