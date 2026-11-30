//! Erasure details that no other test pins down (found by `cargo-mutants`, Task 1.9 Step 4): the cleanup target, what an
//! erasure leaves alone, the counters and file names of the segments it writes, the term the new log starts at and the
//! inventory of the files of a domain (class, liveness, length).

mod common;
mod erase_support;
mod group_support;
mod read_support;

use std::collections::BTreeMap;

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_model::{Outcome, Signal};
use sp_sim::Disk;
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::erase::{CLEANUP_TARGET_NS, EraseReport, NOT_GUARANTEED};
use sp_storage::erase_guard::NoGuard;
use sp_storage::residual::{FileClass, HeldReason};
use sp_storage::snapshot::GenerationSnapshot;

const S: u16 = 30;

fn committed(outcome: Outcome<DenyCursor>) -> DenyCursor {
    match outcome {
        Outcome::Applied(cursor) => cursor,
        other => panic!("the deny was answered {other:?}"),
    }
}

/// A batch of one log record (`marker` in its body and key) at `time_ns`.
fn put_log(engine: &E, t: &Tenant, no: u64, marker: &[u8], time_ns: i64) {
    let record = marked(t, slot(S), marker, no as usize, time_ns);
    applied(engine.append(&ctx(), &t.scope(), &batch(t, slot(S), no, no, vec![record])));
}

/// A batch of four log records at 10, 20, 30 and 40: the two in the middle are the ones the range 15..35 denies.
fn put_mixed(engine: &E, t: &Tenant, no: u64) {
    let mut records = Vec::new();
    for (i, (marker, time)) in [(KEEP, 10), (DEAD, 20), (DEAD, 30), (KEEP, 40)]
        .into_iter()
        .enumerate()
    {
        records.push(marked(t, slot(S), marker, 4 * (no as usize - 1) + i, time));
    }
    applied(engine.append(&ctx(), &t.scope(), &batch(t, slot(S), no, no, records)));
}

fn deny_range(engine: &E, t: &Tenant) {
    committed(engine.deny(
        &ctx(),
        &admin(t, 1),
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Log,
            start_ns: 15,
            end_ns: 35,
        }],
    ));
}

/// Every file under the domains, by path.
fn files(rig: &Rig) -> BTreeMap<String, Vec<u8>> {
    sim_files(&rig.disk, "data").into_iter().collect()
}

fn plant(rig: &Rig, path: &str, bytes: &[u8]) {
    rig.disk.with(|d| {
        let file = d.create(std::path::Path::new(path)).expect("create a file");
        d.write_all_at(file, 0, bytes).expect("write");
        d.sync_data(file).expect("sync");
    });
}

// obligation: I-mut-3
#[test]
fn a_report_is_within_the_cleanup_target_when_it_took_no_longer_than_one_day() {
    assert_eq!(CLEANUP_TARGET_NS, 86_400 * 1_000_000_000);
    let report = |cleanup_ns| EraseReport {
        slots: Vec::new(),
        rows_erased: 0,
        files_removed: 0,
        held: Vec::new(),
        complete: true,
        cleanup_ns,
        not_guaranteed: NOT_GUARANTEED,
    };
    assert!(report(0).within_cleanup_target());
    assert!(report(CLEANUP_TARGET_NS).within_cleanup_target());
    assert!(!report(CLEANUP_TARGET_NS + 1).within_cleanup_target());
}

// obligation: I-mut-3
#[test]
fn the_inventory_classifies_every_file_of_a_domain_and_reports_its_length() {
    let rig = Rig::new(1301);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    engine.cut_now(&ctx(), slot(S)).expect("a cut");
    // files the store did not write, and the marker and the burned number it may leave
    let burned = "data/g30/BURNED-00000000000000000099";
    plant(&rig, "data/g30/UNCERTAIN", b"u");
    plant(&rig, burned, b"bb");
    plant(&rig, "data/g30/stray.dat", b"stray");
    // generation 1 of the WAL and of the metadata database is the plain name: `wal-1` and `meta-1` are not its children
    plant(&rig, "data/g30/wal-1/seg-00000001", b"w");
    plant(&rig, "data/g30/meta-1/meta.redb", b"m");
    // the inventory names a file by its path below the domain's directory
    let actual: BTreeMap<String, Vec<u8>> = files(&rig)
        .into_iter()
        .map(|(path, bytes)| {
            let below = path
                .strip_prefix("data/g30/")
                .expect("a file of the domain");
            (below.to_owned(), bytes)
        })
        .collect();
    let residual = engine.residual();
    assert!(residual.unavailable.is_empty());
    let listed: BTreeMap<&str, &sp_storage::residual::ResidualFile> = residual
        .files
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();
    assert_eq!(listed.len(), actual.len(), "every file is listed once");
    for (path, bytes) in &actual {
        let file = listed
            .get(path.as_str())
            .unwrap_or_else(|| panic!("{path} is not listed"));
        assert_eq!(file.len, bytes.len() as u64, "the length of {path}");
        // an earlier root is superseded by the root the cut published
        assert!(
            file.live || file.class == FileClass::Root,
            "{path} is live: nothing but a root is superseded"
        );
    }
    let class = |path: &str| listed.get(path).unwrap_or_else(|| panic!("{path}")).class;
    for pointer in [
        "CURRENT",
        "DOMAIN",
        "UNCERTAIN",
        "BURNED-00000000000000000099",
    ] {
        assert_eq!(class(pointer), FileClass::Pointer, "{pointer}");
    }
    // `LOCK`, `CREATED` and `VERIFIED` are not in every domain at this point: they are checked when listed
    for pointer in ["LOCK", "CREATED", "VERIFIED"] {
        if listed.contains_key(pointer) {
            assert_eq!(class(pointer), FileClass::Pointer, "{pointer}");
        }
    }
    for other in ["stray.dat", "wal-1/seg-00000001", "meta-1/meta.redb"] {
        assert_eq!(class(other), FileClass::Other, "{other}");
    }
    assert_eq!(class("wal/frontier"), FileClass::Frontier);
    assert_eq!(class("meta/meta.redb"), FileClass::Metadata);
    assert!(
        actual.values().filter(|bytes| bytes.len() > 1).count() >= 8,
        "the lengths above are not all trivial"
    );
    engine.close().ok();
}

// obligation: I-mut-3
#[test]
fn the_files_of_the_replaced_file_generation_are_superseded_and_those_of_the_new_one_live() {
    let rig = Rig::new(1302);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, DEAD, 20);
    deny_range(&engine, &t);
    // a guard that holds everything keeps the superseded files, so the inventory still lists them
    struct HoldAll;
    impl sp_storage::erase_guard::EraseGuard for HoldAll {
        fn veto(&self, _path: &str, _class: FileClass) -> Option<String> {
            Some("a hold".to_owned())
        }
    }
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &HoldAll)
        .expect("erased");
    assert!(!report.complete, "{report:?}");
    let residual = engine.residual();
    let generations_of = |class: FileClass| {
        let mut found: Vec<(u64, bool)> = residual
            .files
            .iter()
            .filter(|f| f.class == class)
            .map(|f| (f.generation, f.live))
            .collect();
        found.sort_unstable();
        found
    };
    assert_eq!(generations_of(FileClass::Metadata), [(1, false), (2, true)]);
    assert_eq!(generations_of(FileClass::Wal), [(1, false), (2, true)]);
    assert_eq!(generations_of(FileClass::Frontier), [(1, false), (2, true)]);
    engine.close().ok();
}

// obligation: I-mut-3
#[test]
fn an_erasure_drops_a_segment_that_loses_every_row_and_the_new_log_starts_in_the_term_of_the_store()
{
    let rig = Rig::new(1303);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    // batch 1 is sealed by a cut and is all inside the denied range
    put_log(&engine, &t, 1, DEAD, 20);
    engine.cut_now(&ctx(), slot(S)).expect("a cut");
    put_log(&engine, &t, 2, KEEP, 10);
    deny_range(&engine, &t);
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    let slot_report = &report.slots[0];
    assert_eq!(slot_report.segments_dropped, 1, "{slot_report:?}");
    assert_eq!(slot_report.segments_rewritten, 0, "{slot_report:?}");
    assert_eq!(slot_report.segments_kept, 0, "{slot_report:?}");
    assert_eq!(slot_report.rows_erased, 1);
    // the snapshot the new generation starts from names the cut and the term of the entry it follows: every entry of
    // the single-voter log is in term 1
    let snapshots: Vec<_> = files(&rig)
        .into_iter()
        .filter(|(path, _)| path.ends_with("snapshot.spsn"))
        .collect();
    let (_, bytes) = snapshots
        .iter()
        .max_by_key(|(path, _)| path.clone())
        .expect("a snapshot");
    let snapshot = GenerationSnapshot::decode(bytes).expect("the snapshot decodes");
    assert_eq!(snapshot.base_index, slot_report.cut);
    assert!(snapshot.base_index > 0);
    assert_eq!(snapshot.base_term, 1);
    engine.close().ok();
}

// obligation: I-mut-3
#[test]
fn two_sealed_segments_of_one_key_that_lose_rows_are_rewritten_under_two_names() {
    let rig = Rig::new(1304);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_mixed(&engine, &t, 1);
    engine.cut_now(&ctx(), slot(S)).expect("a cut");
    put_mixed(&engine, &t, 2);
    engine.cut_now(&ctx(), slot(S)).expect("a cut");
    deny_range(&engine, &t);
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    let slot_report = &report.slots[0];
    assert_eq!(slot_report.segments_rewritten, 2, "{slot_report:?}");
    assert_eq!(slot_report.segments_dropped, 0, "{slot_report:?}");
    assert_eq!(slot_report.segments_written, 0, "{slot_report:?}");
    assert_eq!(slot_report.rows_erased, 4);
    // the two files of the key are told apart by the ordinal at the end of their names: 1 and 2
    let mut ordinals: Vec<String> = files(&rig)
        .into_keys()
        .filter(|path| path.ends_with(".seg"))
        .map(|path| path.rsplit('-').next().expect("a name").to_owned())
        .collect();
    ordinals.sort();
    assert_eq!(ordinals, ["1.seg", "2.seg"]);
    let bodies = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the rows");
    assert_eq!(bodies.len(), 4, "each batch keeps the rows at 10 and 40");
    engine.close().ok();
}

// obligation: I-mut-8
#[test]
fn an_unknown_file_in_a_member_directory_is_never_reclaimed_and_is_residue_once_superseded() {
    let rig = Rig::new(1305);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, DEAD, 20);
    deny_range(&engine, &t);
    // in the directories of the first file generation, which the erasure supersedes
    for stray in ["data/g30/wal/stray.dat", "data/g30/meta/stray.dat"] {
        plant(&rig, stray, b"stray");
    }
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    // the residue of the erased generation is not removed, and the erasure does not call itself complete
    assert!(!report.complete, "{report:?}");
    let mut held: Vec<&str> = report.held.iter().map(|f| f.path.as_str()).collect();
    held.sort_unstable();
    assert_eq!(held, ["meta/stray.dat", "wal/stray.dat"], "{report:?}");
    // and in those of the generation it published
    for stray in ["data/g30/wal-2/stray.dat", "data/g30/meta-2/stray.dat"] {
        plant(&rig, stray, b"stray");
    }
    let residual = engine.residual();
    for (dir, superseded) in [
        ("wal", true),
        ("meta", true),
        ("wal-2", false),
        ("meta-2", false),
    ] {
        let path = format!("{dir}/stray.dat");
        let file = residual
            .files
            .iter()
            .find(|f| f.path == path)
            .unwrap_or_else(|| panic!("{path} is not listed"));
        assert_eq!(file.class, FileClass::Other, "{path}");
        // the live generation's unknown file is live state; a superseded generation's is residue of the erasure, held
        // for good: never live, never removed by the store
        assert_eq!(file.live, !superseded, "{path}: {file:?}");
        let held: &[HeldReason] = if superseded {
            &[HeldReason::Unknown]
        } else {
            &[]
        };
        assert_eq!(file.held, held, "{path}");
        assert!(
            files(&rig).contains_key(&format!("data/g30/{path}")),
            "{path} was removed"
        );
    }
    // while the metadata database of the replaced generation was superseded, and is gone
    assert!(!files(&rig).contains_key("data/g30/meta/meta.redb"));
    engine.close().ok();
}
