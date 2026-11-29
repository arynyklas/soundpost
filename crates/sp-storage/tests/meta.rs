//! The metadata store as a member of a write domain (controller rulings R-13 to R-19, built like `GroupWal`): one owner,
//! no path or disk after the open, one latch through the domain's mutex, a refusing adapter after a latch, an atomic
//! creation, the restart barrier, damaged files, and the semantics of a transaction.

mod meta_support;

use std::fs;
use std::path::Path;

use meta_support::{
    CHILD, Ctl, Gate, Hook, ReadSide, Store, commit_writes, crash_at,
    damage_pages_only_in_the_latest, domain_on, domain_with, drive, find_in_file,
    flip_primary_slot_checksum, matches, parameters, plan, public_signatures, read_file, receipt,
    receipt_key, sim_disk, sim_disk_torn, states, universe, who, words, write_file,
};
use sp_durablefs::{DomainDisk, LatchPolicy, Member};
use sp_model::{Cause, Cursor, Fault, Id};
use sp_sim::{CrashPolicy, Disk, DiskError, Rng, Seed, SimDisk, Suite, World, sim};
use sp_storage::meta::{
    Applied, Deny, DenyKey, META_POINTS, MetaError, MetaStore, OrgEpoch, Outcome, OutcomeKind,
    Receipt, ReceiptKey, SIGNALS, Signal, Tombstone, TombstoneKey,
};
use sp_storage::wal::{GroupConfig, GroupError, GroupWal};

/// `T: Clone` makes `T::some_item` ambiguous, which is a compile error: the owner lock cannot be duplicated.
trait AmbiguousIfClone<A> {
    fn some_item() {}
}
impl<T> AmbiguousIfClone<()> for T {}
impl<T: Clone> AmbiguousIfClone<u8> for T {}

// obligation: I-meta-1
#[test]
fn no_public_function_of_the_meta_store_takes_a_disk_or_a_path_after_open() {
    let source =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/meta/store.rs"))
            .expect("read store.rs");
    let signatures = public_signatures(&source);

    // Every public function is known: adding one means reviewing it against the rule below. The store, its
    // transaction and its snapshot are in one file; there is no acknowledgement here, the domain has the only one.
    let mut names: Vec<&str> = signatures.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    let mut expected = vec![
        // MetaStore
        "open",
        "open_with_crash",
        "dir",
        "is_latched",
        "commit",
        "snapshot",
        "close",
        "into_disk",
        // Tx
        "applied",
        "set_applied",
        "receipt",
        "put_receipt",
        "remove_receipt",
        "prune_receipts",
        "tombstone",
        "put_tombstone",
        "remove_tombstone",
        "deny",
        "put_deny",
        "org_epoch",
        "put_org_epoch",
        "put_outcome",
        "remove_outcomes_through",
        // Snapshot
        "applied",
        "receipt",
        "tombstone",
        "deny",
        "each_deny",
        "each_receipt",
        "org_epoch",
        "each_org_epoch",
        "each_tombstone",
        "outcome",
        "table_names",
        "shapes",
    ];
    expected.sort_unstable();
    assert_eq!(names, expected, "a public function was added or removed");

    for (name, signature) in &signatures {
        let params = parameters(signature);
        let takes_self = params.contains("self");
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

// obligation: I-meta-1
#[test]
fn a_meta_store_cannot_be_cloned_so_the_owner_lock_cannot_be_duplicated() {
    // Does not compile if `MetaStore` is `Clone`.
    let _ = <MetaStore<DomainDisk<Gate<SimDisk>>> as AmbiguousIfClone<_>>::some_item;
}

// obligation: I-meta-1
#[test]
fn a_second_opener_of_a_store_fails_at_once_and_a_child_name_is_one_validated_level() {
    let (dom, _ctl) = domain_on(sim_disk(4096, 1));
    let first = Store::open(dom.disk(), CHILD).expect("the first owner opens");
    assert_eq!(
        Store::open(dom.disk(), CHILD).map(|_| ()),
        Err(MetaError::Owned),
        "a second owner of one child"
    );
    // A WAL of the same name is a second owner of the same directory.
    let wal = GroupConfig {
        group: 7,
        generation: 3,
        incarnation: 1,
        segment_bytes: 16 * 4096,
    };
    assert!(
        matches!(
            GroupWal::open(dom.disk(), CHILD, wal),
            Err(GroupError::Owned)
        ),
        "a WAL opened in the directory of a store"
    );
    // Another child is another owner of its directory, but a write domain holds one metadata database (row I-meta-12):
    // a second store in the same domain is refused whatever its child name.
    assert_eq!(
        Store::open(dom.disk(), "other").map(|_| ()),
        Err(MetaError::Owned),
        "a second metadata database in one write domain"
    );
    for bad in [
        "",
        "a/b",
        "..",
        ".",
        "/abs",
        "a\\b",
        "x y",
        "CURRENT",
        "VERIFIED",
        "UNCERTAIN",
        "LOCK",
        "staging",
        "root-1",
        "gen-2",
        "BURNED-3",
    ] {
        assert!(
            matches!(Store::open(dom.disk(), bad), Err(MetaError::ChildName(_))),
            "{bad:?} was accepted as a child name"
        );
    }
    // The lock is released with the owner.
    drop(first);
    drop(Store::open(dom.disk(), CHILD).expect("the child is free again"));
    assert!(
        GroupWal::open(dom.disk(), CHILD, wal).is_ok(),
        "the WAL of that name opens once the store is gone"
    );
}

/// The operations of one commit on a store that already holds one commit (the ones a test fails or kills one by one).
fn commit_operations() -> usize {
    let plan = plan(1, 2, 20);
    let (dom, ctl) = domain_on(sim_disk(4096, 9));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    commit_writes(&mut store, &plan[0]).expect("first commit");
    ctl.begin(usize::MAX);
    commit_writes(&mut store, &plan[1]).expect("second commit");
    ctl.count()
}

// obligation: I-meta-2
#[test]
fn a_failed_backend_call_latches_the_whole_domain_before_it_is_returned_and_the_other_way_round() {
    let plan = plan(1, 2, 20);
    let total = commit_operations();
    assert!(total >= 4, "a commit made {total} operations");
    for k in 0..total {
        let (dom, ctl) = domain_on(sim_disk(4096, 9));
        let mut store = Store::open(dom.disk(), CHILD).expect("open");
        // A sibling member of the same domain: a WAL (a write domain holds one metadata database, row I-meta-12).
        let mut sibling = GroupWal::open(
            dom.disk(),
            "sibling",
            GroupConfig {
                group: 8,
                generation: 1,
                incarnation: 1,
                segment_bytes: 16 * 4096,
            },
        )
        .expect("the sibling opens");
        sibling
            .create(0, 0, sp_storage::wal::HardState::default())
            .expect("the sibling's WAL is created");
        commit_writes(&mut store, &plan[0]).expect("first commit");
        ctl.begin_failing(k);
        let fault = commit_writes(&mut store, &plan[1]).expect_err(&format!(
            "operation {k} of {total} failed and the commit succeeded"
        ));
        assert!(
            fault.latched() && !fault.retryable(),
            "operation {k}: {fault:?}"
        );
        // The moment the error is returned the domain is latched: another member refuses at once.
        assert!(dom.is_latched(), "operation {k}: the domain is not latched");
        let after = ctl.count();
        assert!(
            matches!(
                sibling.status(),
                Err(GroupError::DomainLatched | GroupError::Latched(_))
            ),
            "operation {k}: the sibling served after the failure"
        );
        let committed = commit_writes(&mut store, &plan[0]);
        assert!(
            committed.is_err(),
            "operation {k}: a latched store committed"
        );
        drop(store);
        drop(sibling);
        assert_eq!(
            ctl.count(),
            after,
            "operation {k}: something reached the disk after the latch"
        );
    }

    // The other way round: a failure outside the store (another member latches) stops the store at once, and nothing
    // of it reaches the disk, not even what `redb` writes when it is closed.
    let (dom, ctl) = domain_on(sim_disk(4096, 9));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    commit_writes(&mut store, &plan[0]).expect("first commit");
    let mut sibling = dom.disk();
    sibling.latch_domain("a failure of another member");
    let before = ctl.count();
    let fault = commit_writes(&mut store, &plan[1]).expect_err("a commit on a latched domain");
    assert!(fault.latched() && !fault.retryable(), "{fault:?}");
    assert!(store.snapshot().is_err(), "a snapshot on a latched domain");
    assert!(store.is_latched());
    let _ = store.close();
    assert_eq!(ctl.count(), before, "a latched store wrote while it closed");
}

// obligation: I-meta-2
#[test]
fn a_store_refuses_after_the_domain_was_acknowledged_until_it_is_opened_again() {
    let plan = plan(2, 2, 10);
    let (dom, ctl) = domain_on(sim_disk(4096, 2));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    commit_writes(&mut store, &plan[0]).expect("commit");
    let mut sibling = dom.disk();
    sibling.latch_domain("a failure");
    dom.acknowledge_uncertain().expect("acknowledge");
    assert!(!dom.is_latched(), "the acknowledgement lifts the latch");
    // The handle of the store is from before the acknowledgement: it refuses, it never serves.
    let before = ctl.count();
    let fault = commit_writes(&mut store, &plan[1]).expect_err("a revoked store committed");
    assert!(!fault.retryable(), "{fault:?}");
    assert!(
        store.snapshot().is_err(),
        "a revoked store served a snapshot"
    );
    drop(store);
    assert_eq!(ctl.count(), before, "a revoked store touched the disk");
    // Opened again on a new handle, it serves and holds the commit.
    let store = Store::open(dom.disk(), CHILD).expect("open again");
    let universe = universe(&plan);
    matches(
        &store.snapshot().expect("snapshot"),
        &states(&plan)[1],
        &universe,
    )
    .expect("the first commit is there");
}

// obligation: I-meta-3
#[test]
fn a_latch_raised_while_a_commit_completes_reports_it_ambiguous_never_durable() {
    let plan = plan(3, 2, 10);
    let ctl = Ctl::new();
    let dom = domain_with(sim_disk(4096, 3), &ctl);
    let mut sibling = dom.disk();
    // At `meta_committed` the commit is durable and about to be reported: a sibling latches the domain right then.
    let hook = Hook::new(&ctl, move |point| {
        if point == "meta_committed" {
            sibling.latch_domain("a sibling failed while the commit completed");
        }
    });
    let mut store = MetaStore::open_with_crash(dom.disk(), CHILD, hook).expect("open");
    let fault = commit_writes(&mut store, &plan[0]).expect_err("the commit was reported durable");
    assert!(fault.latched() && !fault.retryable(), "{fault:?}");
    assert!(dom.is_latched());
}

fn ops_of_open(existing: bool) -> Vec<String> {
    let (dom, ctl) = domain_on(sim_disk(4096, 4));
    if existing {
        drop(Store::open(dom.disk(), CHILD).expect("create"));
    }
    ctl.begin(usize::MAX);
    let store = Store::open(dom.disk(), CHILD).expect("open");
    let log = ctl.log();
    drop(store);
    log
}

// obligation: I-meta-5
#[test]
fn the_database_file_is_created_synced_and_its_entry_synced_before_first_use() {
    let (dom, ctl) = domain_on(sim_disk(4096, 4));
    ctl.begin(usize::MAX);
    let hook = Hook::new(&ctl, |_| {});
    let store = MetaStore::open_with_crash(dom.disk(), CHILD, &hook).expect("open");
    let log = ctl.log();
    let hits = hook.hits();
    drop(store);
    // `meta_created` is hit once, after the entry was synced: every operation of the creation is behind it.
    let created: Vec<usize> = hits
        .iter()
        .filter(|(point, _)| *point == "meta_created")
        .map(|(_, count)| *count)
        .collect();
    assert_eq!(created.len(), 1, "{hits:?}");
    let created_log = &log[..created[0]];
    let at = |needle: &str| {
        created_log
            .iter()
            .position(|line| line == needle)
            .unwrap_or_else(|| panic!("{needle:?} is not before `meta_created` in {log:#?}"))
    };
    let create = at("create w/meta/meta.redb.new");
    let rename = at("rename w/meta/meta.redb.new w/meta/meta.redb");
    let dir = at("sync_dir w/meta");
    let parent = at("sync_dir w");
    let root = at("sync_dir ");
    assert!(
        create < rename && rename < dir && dir < parent && parent < root,
        "{log:#?}"
    );
    // The file is synced as a whole after redb wrote it and before it is named.
    let synced = created_log
        .iter()
        .take(rename)
        .rposition(|line| line == "sync_data w/meta/meta.redb.new")
        .expect("the new file is synced before the rename");
    assert!(create < synced && synced < rename, "{log:#?}");
    // Nothing writes the final name before the rename.
    assert!(
        created_log
            .iter()
            .take(rename)
            .all(|line| !line.contains("w/meta/meta.redb ") && !line.ends_with("w/meta/meta.redb")),
        "the final name was used before it was renamed into place: {log:#?}"
    );
}

fn creation_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let mut rng = seed.fork("scenario").rng();
    let sector = if rng.below(2) == 0 { 512 } else { 4096 };
    let tear = rng.below(3) == 0;
    // A dry run: the operations of creating the database and closing it.
    let (dom, ctl) = domain_on(sim_disk_torn(sector, tear, seed.fork("dry").0));
    ctl.begin(usize::MAX);
    let run = drive(&dom, &[]);
    if !run.closed {
        return Err(format!("the dry run ended at {run:?}"));
    }
    let total = ctl.count();
    drop(dom);
    let points: Vec<&str> = META_POINTS.to_vec();
    if points != ["meta_created", "meta_staged", "meta_committed"] {
        return Err(format!("the crash points are {points:?}"));
    }
    for k in 0..=total {
        for (i, policy) in [
            CrashPolicy::Lose,
            CrashPolicy::Keep,
            CrashPolicy::Subset,
            CrashPolicy::Subset,
        ]
        .into_iter()
        .enumerate()
        {
            let at = format!(
                "boundary {k} of {total}, policy {policy:?} #{i}, sector {sector}, tear {tear}"
            );
            let (sim, _run) = crash_at(sector, tear, seed, &format!("k{k}p{i}"), k, policy, &[])?;
            let (dom, _ctl) = domain_on(sim);
            let mut store = Store::open(dom.disk(), CHILD)
                .map_err(|e| format!("{at}: the reopen refused: {e}"))?;
            // Whatever the crash left: no database (so a new one), or a complete empty one.
            let snap = store
                .snapshot()
                .map_err(|e| format!("{at}: snapshot: {e}"))?;
            let names = snap.table_names().map_err(|e| format!("{at}: {e}"))?;
            if names
                != [
                    "applied",
                    "deny",
                    "org_epochs",
                    "outcomes",
                    "receipts",
                    "tombstones",
                ]
            {
                return Err(format!("{at}: the tables are {names:?}"));
            }
            let shapes = snap.shapes().map_err(|e| format!("{at}: {e}"))?;
            if shapes.iter().any(|s| s.entries != 0) {
                return Err(format!("{at}: the new store is not empty: {shapes:?}"));
            }
            drop(snap);
            let plan = plan(seed.0, 1, 5);
            commit_writes(&mut store, &plan[0]).map_err(|e| format!("{at}: commit: {e}"))?;
            store.close().map_err(|e| format!("{at}: close: {e}"))?;
        }
    }
    Ok(())
}

// obligation: I-meta-4 kind=sim suite=meta-create-sim
#[test]
fn a_crash_while_the_database_is_created_leaves_no_store_or_a_complete_one() {
    let suite = Suite::new("meta-create-sim", creation_sweep);
    sim::evidence(&suite, 0..16);
}

// obligation: I-meta-6
#[test]
fn opening_an_existing_store_syncs_it_before_exposing_it() {
    let log = ops_of_open(true);
    // The restart barrier is the last thing an open does: the file, then every directory up to the root.
    let tail: Vec<&str> = log.iter().rev().take(4).rev().map(String::as_str).collect();
    assert_eq!(
        tail,
        [
            "sync_data w/meta/meta.redb",
            "sync_dir w/meta",
            "sync_dir w",
            "sync_dir "
        ],
        "{log:#?}"
    );
}

// obligation: I-meta-6
#[test]
fn a_barrier_failure_latches_and_exposes_nothing() {
    let total = ops_of_open(true).len();
    for k in total - 4..total {
        let (dom, ctl) = domain_on(sim_disk(4096, 4));
        drop(Store::open(dom.disk(), CHILD).expect("create"));
        ctl.begin_failing(k);
        let opened = Store::open(dom.disk(), CHILD);
        assert!(
            matches!(opened, Err(MetaError::Disk(_))),
            "barrier operation {k}: {:?}",
            opened.map(|_| ())
        );
        assert!(
            dom.is_latched(),
            "barrier operation {k}: the domain is not latched"
        );
    }
}

// obligation: I-meta-7
#[test]
fn a_damaged_or_empty_database_file_is_a_typed_error_never_a_panic() {
    let seed = 21u64;
    let plan = plan(seed, 3, 60);
    let ids = who(&mut Seed(seed).fork("plan").rng());
    let path = Path::new("w/meta/meta.redb");

    let built = || {
        let (dom, _ctl) = domain_on(sim_disk(4096, 21));
        let mut store = Store::open(dom.disk(), CHILD).expect("open");
        for writes in &plan {
            commit_writes(&mut store, writes).expect("commit");
        }
        store.close().expect("close");
        let gate = dom
            .into_disk()
            .unwrap_or_else(|_| panic!("a handle outlived the store"));
        gate.into_inner()
    };

    // The magic of the file damaged: it is not a database of this format.
    let mut sim = built();
    sim.flip_bit(path, 0, 3).expect("flip");
    let (dom, _ctl) = domain_on(sim);
    let opened = Store::open(dom.disk(), CHILD);
    assert!(
        matches!(
            opened,
            Err(MetaError::Corrupt(_)) | Err(MetaError::Engine(_))
        ),
        "a damaged header: {:?}",
        opened.map(|_| ())
    );

    // An empty file is refused, not initialised in place (a crash can leave one only outside this protocol).
    let mut sim = built();
    let file = sim.open(path).expect("open");
    sim.set_len(file, 0).expect("truncate");
    let (dom, _ctl) = domain_on(sim);
    let opened = Store::open(dom.disk(), CHILD);
    assert!(
        matches!(opened, Err(MetaError::Corrupt(_))),
        "an empty database file: {:?}",
        opened.map(|_| ())
    );

    // Damage inside the live tree: every commit is two-phase, so `redb` refuses (typed) and never falls back to the
    // previous commit slot.
    let mut sim = built();
    let at = find_in_file(&mut sim, path, ids.project.as_bytes());
    assert!(!at.is_empty(), "the project ID is not in the file");
    for offset in &at {
        sim.flip_bit(path, *offset, 5).expect("flip");
    }
    let (dom, _ctl) = domain_on(sim);
    let opened = Store::open(dom.disk(), CHILD);
    assert!(
        matches!(opened, Err(MetaError::Corrupt(_))),
        "damage in the live tree: {:?}",
        opened.map(|_| ())
    );
}

// obligation: I-meta-8
#[test]
fn a_failed_closure_commits_nothing_and_the_store_serves_on() {
    let plan = plan(5, 2, 12);
    let states = states(&plan);
    let universe = universe(&plan);
    let (dom, _ctl) = domain_on(sim_disk(4096, 5));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    commit_writes(&mut store, &plan[0]).expect("first commit");

    // Writes, then a refusal of the closure: nothing is committed.
    let refused = store.commit(|tx| {
        for write in &plan[1] {
            write.apply_to_tx(tx)?;
        }
        Err::<(), Fault>(Fault::from(Cause::Conflict))
    });
    assert_eq!(refused, Err(Fault::from(Cause::Conflict)));
    matches(&store.snapshot().expect("snapshot"), &states[1], &universe)
        .expect("the aborted writes are visible");

    // A closure sees its own writes, and a read-only commit is a commit.
    let key = {
        let mut rng = Seed(1).fork("k").rng();
        let who = who(&mut rng);
        receipt_key(&mut rng, &who)
    };
    let seen = store
        .commit(|tx| {
            let mut rng = Seed(2).fork("v").rng();
            let who = who(&mut rng);
            let value = receipt(&mut rng, &who, 9);
            assert_eq!(tx.receipt(&key)?, None);
            assert_eq!(tx.put_receipt(&key, &value)?, None);
            assert_eq!(tx.receipt(&key)?, Some(value));
            assert_eq!(tx.remove_receipt(&key)?, Some(value));
            tx.receipt(&key)
        })
        .expect("a transaction");
    assert_eq!(seen, None);
    store.commit(|_| Ok(())).expect("an empty commit");
    for writes in &plan[1..] {
        commit_writes(&mut store, writes).expect("commit");
    }
    matches(&store.snapshot().expect("snapshot"), &states[2], &universe).expect("the final state");
}

// obligation: I-meta-22
#[test]
fn the_receipt_sweep_never_removes_a_receipt_above_the_sealed_cursor() {
    let (dom, _ctl) = domain_on(sim_disk(4096, 8));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    let mut rng = Seed(8).fork("k").rng();
    let who = who(&mut rng);
    let (low, high) = (receipt_key(&mut rng, &who), receipt_key(&mut rng, &who));
    let (mut below, mut above) = (receipt(&mut rng, &who, 5), receipt(&mut rng, &who, 50));
    below.dedup_until_ns = 10;
    above.dedup_until_ns = 10;
    store
        .commit(|tx| {
            tx.put_receipt(&low, &below)?;
            tx.put_receipt(&high, &above)?;
            Ok(())
        })
        .expect("two expired receipts, one below and one above the sealed cut 20");
    store
        .commit(|tx| tx.prune_receipts(None, 100, 1_000, 20))
        .expect("a sweep");
    let snapshot = store.snapshot().expect("snapshot");
    assert_eq!(
        snapshot.receipt(&low).expect("read"),
        None,
        "sealed and expired: removed"
    );
    assert_eq!(
        snapshot.receipt(&high).expect("read"),
        Some(above),
        "above the sealed cut: a replay needs it"
    );
}

// obligation: I-meta-8
#[test]
fn a_snapshot_keeps_its_commit_while_later_commits_land() {
    let plan = plan(6, 3, 15);
    let states = states(&plan);
    let universe = universe(&plan);
    let (dom, _ctl) = domain_on(sim_disk(4096, 6));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    commit_writes(&mut store, &plan[0]).expect("commit");
    let pinned = store.snapshot().expect("pin");
    commit_writes(&mut store, &plan[1]).expect("commit");
    commit_writes(&mut store, &plan[2]).expect("commit");
    matches(&pinned, &states[1], &universe).expect("the pinned reader still sees its commit");
    matches(&store.snapshot().expect("snapshot"), &states[3], &universe).expect("the new reader");
}

// obligation: I-meta-8
#[test]
fn every_entry_round_trips_through_its_encoding_at_the_extremes() {
    let (dom, _ctl) = domain_on(sim_disk(4096, 7));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    let mut rng = Seed(7).fork("ids").rng();
    let id = |rng: &mut dyn Rng| Id::random(rng);
    let (a, b, c, d, e, f) = (
        id(&mut rng),
        id(&mut rng),
        id(&mut rng),
        id(&mut rng),
        id(&mut rng),
        id(&mut rng),
    );
    let group = id(&mut rng);
    let key63 = ReceiptKey::new(a, b, c, d, 63, e).expect("slot 63");
    let key0 = ReceiptKey::new(a, b, c, d, 0, f).expect("slot 0");
    assert!(
        ReceiptKey::new(a, b, c, d, 64, e).is_err(),
        "slot 64 does not exist"
    );
    let full = Receipt {
        hash: [0xFF; 32],
        cursor: Cursor {
            group,
            index: u64::MAX,
        },
        retain_until_ns: u64::MAX,
        signal_deadlines: [u64::MAX; SIGNALS],
        dedup_until_ns: u64::MAX,
    };
    let empty = Receipt {
        hash: [0; 32],
        cursor: Cursor { group, index: 0 },
        retain_until_ns: 0,
        signal_deadlines: [0; SIGNALS],
        dedup_until_ns: 0,
    };
    let applied_max = Applied {
        index: u64::MAX,
        term: u64::MAX,
        generation: u64::MAX,
    };
    let tomb_keys: Vec<TombstoneKey> = Signal::ALL
        .into_iter()
        .map(|signal| TombstoneKey::new(a, b, signal, u64::MAX - u64::from(signal.code()), c))
        .collect();
    let tomb = Tombstone {
        end_ns: u64::MAX,
        epoch: u64::MAX,
        fence_index: u64::MAX,
    };
    let deny_key = DenyKey { org: a, project: b };
    let deny = Deny {
        generation: u64::MAX,
        fence_index: 0,
    };
    // the epoch of an organization is a row of its own table: a project that has the organization's own identifier is a
    // row of `deny`, and neither can stand for the other (row D4-6)
    let same_id_key = DenyKey { org: a, project: a };
    let same_id = Deny {
        generation: 7,
        fence_index: 3,
    };
    let org_epoch = OrgEpoch {
        epoch: u64::MAX,
        fence_index: 9,
    };
    store
        .commit(|tx| {
            tx.put_receipt(&key63, &full)?;
            tx.put_receipt(&key0, &empty)?;
            tx.set_applied(&group, applied_max)?;
            for key in &tomb_keys {
                tx.put_tombstone(key, &tomb)?;
            }
            tx.put_deny(&deny_key, &deny)?;
            tx.put_deny(&same_id_key, &same_id)?;
            tx.put_org_epoch(&a, &org_epoch)?;
            Ok(())
        })
        .expect("commit");
    store.close().expect("close");
    let store = Store::open(dom.disk(), CHILD).expect("reopen");
    let snap = store.snapshot().expect("snapshot");
    assert_eq!(snap.receipt(&key63).expect("get"), Some(full));
    assert_eq!(snap.receipt(&key0).expect("get"), Some(empty));
    assert_eq!(snap.applied(&group).expect("get"), Some(applied_max));
    for key in &tomb_keys {
        assert_eq!(snap.tombstone(key).expect("get"), Some(tomb), "{key:?}");
        assert!(key.signal().is_some());
    }
    assert_eq!(snap.deny(&deny_key).expect("get"), Some(deny));
    assert_eq!(snap.deny(&same_id_key).expect("get"), Some(same_id));
    assert_eq!(snap.org_epoch(&a).expect("get"), Some(org_epoch));
    assert_eq!(snap.org_epoch(&b).expect("get"), None);
    let (mut denies, mut epochs) = (Vec::new(), Vec::new());
    snap.each_deny(|key, held| denies.push((key, held)))
        .expect("each deny");
    snap.each_org_epoch(|org, held| epochs.push((org, held)))
        .expect("each epoch");
    assert_eq!(
        denies.len(),
        2,
        "the epoch of an organization is not a deny row"
    );
    assert_eq!(epochs, [(a, org_epoch)]);
    assert_eq!(
        snap.receipt(&ReceiptKey::new(a, b, c, d, 1, e).expect("key"))
            .expect("get"),
        None
    );
}

// obligation: I-meta-9
#[test]
fn damage_to_the_latest_synced_commit_is_refused_never_served_as_the_previous_one() {
    let path = Path::new("w/meta/meta.redb");
    for mode in ["none", "slot", "tree"] {
        for sector in [512usize, 4096] {
            let plan = plan(31, 3, 40);
            let states = states(&plan);
            let universe = universe(&plan);
            let (dom, ctl) = domain_on(sim_disk(sector, 31));
            let mut probe = dom.disk();
            let mut store = Store::open(dom.disk(), CHILD).expect("open");
            commit_writes(&mut store, &plan[0]).expect("commit A");
            let previous = read_file(&mut probe, path);
            commit_writes(&mut store, &plan[1]).expect("commit B returned");
            // The process dies without a graceful close: there is a previous valid slot and no shutdown rewrite.
            ctl.die();
            drop(store);
            drop(probe);
            let gate = dom
                .into_disk()
                .unwrap_or_else(|_| panic!("a handle outlived the store"));
            let mut sim = gate.into_inner();
            sim.crash(CrashPolicy::Lose);
            let mut image = read_file(&mut sim, path);
            match mode {
                "slot" => flip_primary_slot_checksum(&mut image),
                "tree" => assert!(
                    damage_pages_only_in_the_latest(&mut image, &previous) > 0,
                    "commit B wrote no page of its own"
                ),
                _ => {}
            }
            write_file(&mut sim, path, &image);
            let (dom, _ctl) = domain_on(sim);
            let opened = Store::open(dom.disk(), CHILD);
            if mode == "none" {
                let store = opened.unwrap_or_else(|e| panic!("sector {sector}: undamaged: {e}"));
                matches(&store.snapshot().expect("snapshot"), &states[2], &universe)
                    .expect("the undamaged store holds commit B");
            } else {
                assert!(
                    matches!(opened, Err(MetaError::Corrupt(_))),
                    "sector {sector}, damage to the {mode} of the latest commit: {:?}",
                    opened.map(|_| ())
                );
            }
        }
    }
}

// obligation: I-meta-10
#[test]
fn a_commit_is_published_in_two_phases_with_a_sync_between_the_writes() {
    let plan = plan(32, 2, 20);
    let (dom, ctl) = domain_on(sim_disk(4096, 32));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    commit_writes(&mut store, &plan[0]).expect("first commit");
    ctl.begin(usize::MAX);
    commit_writes(&mut store, &plan[1]).expect("second commit");
    let log = ctl.log();
    let syncs: Vec<usize> = log
        .iter()
        .enumerate()
        .filter(|(_, line)| *line == "sync_data w/meta/meta.redb")
        .map(|(i, _)| i)
        .collect();
    // Two syncs publish the commit (a commit that grows the file has one more, measured in `meta_bounds.rs`).
    assert!((2..=3).contains(&syncs.len()), "syncs per commit: {log:#?}");
    let (first, last) = (syncs[syncs.len() - 2], syncs[syncs.len() - 1]);
    // The pages and the inactive slot are synced first; only then is the selector written, and synced.
    assert!(
        log[first + 1..last]
            .iter()
            .any(|line| line.starts_with("write w/meta/meta.redb @0+")),
        "no header write between the two publishing syncs: {log:#?}"
    );
    assert!(
        log[..first]
            .iter()
            .any(|line| line.starts_with("write w/meta/meta.redb @0+")),
        "the inactive slot was not written before the first publishing sync: {log:#?}"
    );
    assert!(
        log[last + 1..]
            .iter()
            .all(|line| !line.starts_with("write w/meta/meta.redb")),
        "something was written after the selector was synced: {log:#?}"
    );
}

// obligation: I-meta-11
#[test]
fn a_failed_non_sync_call_through_a_latching_handle_latches_the_domain_before_it_returns() {
    let probe = Path::new("w/probe");
    // By default only a failed sync latches (the WAL and the generation root decide for the rest themselves).
    let (dom, ctl) = domain_on(sim_disk(4096, 33));
    let mut handle = dom.disk();
    let file = handle.create(probe).expect("create");
    ctl.begin_failing(0);
    assert!(handle.write_all_at(file, 0, b"x").is_err());
    assert!(!dom.is_latched(), "a failed write latched by default");

    // A handle that asks for it: the latch is set under the same acquisition of the domain's mutex as the failing call,
    // so it is there the moment the error is returned (nothing of another member can run in between).
    let (dom, ctl) = domain_on(sim_disk(4096, 33));
    let mut handle = dom.disk();
    handle.set_latch_policy(LatchPolicy::AnyError);
    let file = handle.create(probe).expect("create");
    ctl.begin_failing(0);
    assert!(handle.write_all_at(file, 0, b"x").is_err());
    assert!(dom.is_latched(), "a failed write did not latch the domain");
    assert!(
        ctl.log().iter().any(|line| line.contains("UNCERTAIN")),
        "the marker was not written in the same step: {:#?}",
        ctl.log()
    );
}

// obligation: I-meta-11
#[test]
fn a_failed_open_length_or_read_of_the_database_latches_the_domain() {
    for side in [ReadSide::Open, ReadSide::Len, ReadSide::Read] {
        let (dom, ctl) = domain_on(sim_disk(4096, 34));
        drop(Store::open(dom.disk(), CHILD).expect("create"));
        assert!(!dom.is_latched());
        ctl.fail_next(side);
        let opened = Store::open(dom.disk(), CHILD);
        assert!(
            matches!(opened, Err(MetaError::Disk(DiskError::ReadFailed))),
            "{side:?}: {:?}",
            opened.map(|_| ())
        );
        assert!(
            dom.is_latched(),
            "a failed {side:?} did not latch the domain"
        );
    }
}

// obligation: I-meta-13
#[test]
fn a_latch_policy_can_only_be_tightened_never_downgraded() {
    let probe = Path::new("w/probe");
    // A handle that asked for `AnyError` stays on it.
    let (dom, ctl) = domain_on(sim_disk(4096, 35));
    let mut handle = dom.disk();
    handle.set_latch_policy(LatchPolicy::AnyError);
    handle.set_latch_policy(LatchPolicy::SyncOnly);
    let file = handle.create(probe).expect("create");
    ctl.begin_failing(0);
    assert!(handle.write_all_at(file, 0, b"x").is_err());
    assert!(
        dom.is_latched(),
        "a weaker policy was accepted after a stricter one"
    );

    // The handle of a metadata store, given back by the store, cannot be weakened either.
    let (dom, ctl) = domain_on(sim_disk(4096, 35));
    let store = Store::open(dom.disk(), CHILD).expect("open");
    let mut handle = store.into_disk();
    handle.set_latch_policy(LatchPolicy::SyncOnly);
    let file = handle.create(probe).expect("create");
    ctl.begin_failing(0);
    assert!(handle.write_all_at(file, 0, b"x").is_err());
    assert!(
        dom.is_latched(),
        "the policy of a metadata store's handle was downgraded"
    );
}

// obligation: I-meta-11
#[test]
fn a_missing_file_probe_is_an_answer_but_any_other_failure_of_it_latches() {
    let (dom, ctl) = domain_on(sim_disk(4096, 36));
    let mut handle = dom.disk();
    // A missing file is the answer, whatever the handle's policy, and latches nothing.
    assert!(
        handle
            .open_if_exists(Path::new("w/missing"))
            .expect("a probe")
            .is_none()
    );
    assert_eq!(handle.remove_if_exists(Path::new("w/missing")), Ok(()));
    assert!(!dom.is_latched(), "a missing file latched the domain");
    // Any other failure of the probe latches under the same acquisition of the mutex, even on a default handle.
    handle.create(Path::new("w/exists")).expect("create");
    ctl.fail_next(ReadSide::Open);
    assert_eq!(
        handle.open_if_exists(Path::new("w/exists")).err(),
        Some(DiskError::ReadFailed)
    );
    assert!(dom.is_latched(), "a failed probe did not latch the domain");
}

// obligation: I-meta-11
#[test]
fn a_failed_confinement_check_latches_the_domain_in_the_same_step() {
    // The owner acquisition of an open: the policy is chosen before it, and its confinement I/O is covered.
    let (dom, ctl) = domain_on(sim_disk(4096, 37));
    ctl.fail_next(ReadSide::Confined);
    let opened = Store::open(dom.disk(), CHILD);
    assert!(
        matches!(opened, Err(MetaError::Disk(DiskError::ReadFailed))),
        "{:?}",
        opened.map(|_| ())
    );
    assert!(
        dom.is_latched(),
        "a failed confinement check of the owner lock did not latch"
    );

    // A gated call of a strict handle: the confinement check before the operation.
    let (dom, ctl) = domain_on(sim_disk(4096, 37));
    let mut handle = dom.disk();
    handle.set_latch_policy(LatchPolicy::AnyError);
    ctl.fail_next(ReadSide::Confined);
    assert_eq!(
        handle.create(Path::new("w/x")).err(),
        Some(DiskError::ReadFailed)
    );
    assert!(
        dom.is_latched(),
        "a failed confinement check of a call did not latch"
    );

    // A default handle is unchanged, and a refused path is validation, not I/O: neither latches.
    let (dom, ctl) = domain_on(sim_disk(4096, 37));
    let mut handle = dom.disk();
    ctl.fail_next(ReadSide::Confined);
    assert!(handle.create(Path::new("w/x")).is_err());
    assert!(!dom.is_latched(), "a default handle latched on confinement");
    let (dom, _ctl) = domain_on(sim_disk(4096, 37));
    let mut strict = dom.disk();
    strict.set_latch_policy(LatchPolicy::AnyError);
    assert_eq!(
        strict.create(Path::new("elsewhere/x")).err(),
        Some(DiskError::InvalidPath)
    );
    assert!(!dom.is_latched(), "a refused path latched the domain");
}

// obligation: I-meta-8
#[test]
fn outcomes_round_trip_at_their_extremes_and_are_removed_through_an_index_without_touching_another_group()
 {
    let (dom, _ctl) = domain_on(sim_disk(4096, 5));
    let mut store = Store::open(dom.disk(), CHILD).expect("open");
    let mut rng = Seed(5).rng();
    let (w, other) = (who(&mut rng), who(&mut rng));
    let kinds = [
        OutcomeKind::Admitted,
        OutcomeKind::Replayed,
        OutcomeKind::Conflict,
        OutcomeKind::InvalidRoute,
        OutcomeKind::InvalidBatch,
    ];
    let mut stored = Vec::new();
    for (at, index) in [1u64, 2, 3, 4, 5, u64::MAX].into_iter().enumerate() {
        let kind = kinds[at % kinds.len()];
        let held = kind
            .answers_with_receipt()
            .then(|| receipt(&mut rng, &w, index));
        let mut outcome = Outcome::new(kind, u64::MAX - at as u64, at as u64, u64::MAX, held)
            .expect("an outcome");
        if kind == OutcomeKind::Admitted {
            // the first, the last of a byte, the first of the next byte and the last record a batch may hold
            for ordinal in [0, 7, 8, 511] {
                outcome.mark_row(ordinal);
            }
        }
        stored.push((index, outcome));
    }
    // a kind that answers with a receipt needs one, and a rejection holds none
    assert!(Outcome::new(OutcomeKind::Admitted, 1, 2, 3, None).is_err());
    assert!(
        Outcome::new(
            OutcomeKind::Conflict,
            1,
            2,
            3,
            Some(receipt(&mut rng, &w, 1))
        )
        .is_err()
    );
    let foreign = Outcome::new(OutcomeKind::Conflict, 1, 2, 3, None).expect("an outcome");
    store
        .commit(|tx| {
            for (index, outcome) in &stored {
                tx.put_outcome(&w.group, *index, outcome)?;
            }
            tx.put_outcome(&other.group, 2, &foreign)
        })
        .expect("commit the outcomes");
    let snapshot = store.snapshot().expect("snapshot");
    for (index, outcome) in &stored {
        assert_eq!(
            snapshot.outcome(&w.group, *index).expect("read"),
            Some(*outcome),
            "the outcome of entry {index}"
        );
    }
    assert_eq!(snapshot.outcome(&w.group, 6).expect("read"), None);
    assert_eq!(
        snapshot.outcome(&other.group, 2).expect("read"),
        Some(foreign)
    );
    assert_eq!(snapshot.outcome(&other.group, 1).expect("read"), None);
    drop(snapshot);

    // a cut seals the entries through 3: their outcomes go in the transaction of the next apply, the rest and the other
    // group's stay
    store
        .commit(|tx| tx.remove_outcomes_through(&w.group, 3))
        .expect("remove");
    let snapshot = store.snapshot().expect("snapshot");
    for (index, outcome) in &stored {
        let found = snapshot.outcome(&w.group, *index).expect("read");
        assert_eq!(
            found,
            (*index > 3).then_some(*outcome),
            "entry {index} after the removal through 3"
        );
    }
    assert_eq!(
        snapshot.outcome(&other.group, 2).expect("read"),
        Some(foreign),
        "another group's outcome was removed"
    );
}
