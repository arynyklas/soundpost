//! The simulated disk's fault model: what a crash may leave behind, and what it may never take.

use std::collections::BTreeSet;
use std::path::Path;

use sp_sim::{CrashPolicy, Disk, DiskConfig, DiskError, Faults, Seed, SimDisk};

const SS: usize = 4096;

fn p(path: &str) -> &Path {
    Path::new(path)
}

fn disk(seed: u64) -> SimDisk {
    SimDisk::standalone(DiskConfig::default(), Seed(seed))
}

fn read(d: &mut SimDisk, f: <SimDisk as Disk>::File, offset: usize, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    d.read_exact_at(f, offset as u64, &mut buf).expect("read");
    buf
}

/// One sector of a file as a single byte value when it is uniform, `None` when it mixes values.
fn uniform(sector: &[u8]) -> Option<u8> {
    let first = *sector.first()?;
    sector.iter().all(|b| *b == first).then_some(first)
}

const POLICIES: [CrashPolicy; 3] = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset];

/// A synced file of `sectors` sectors filled with `old`, then fully overwritten with `new` and not synced.
fn overwritten(seed: u64, sectors: usize, old: u8, new: u8) -> SimDisk {
    let mut d = disk(seed);
    let f = d.create(p("wal/seg")).expect("create");
    d.write_all_at(f, 0, &vec![old; sectors * SS])
        .expect("write");
    d.sync_data(f).expect("sync");
    d.sync_dir(p("wal")).expect("sync dir");
    d.write_all_at(f, 0, &vec![new; sectors * SS])
        .expect("overwrite");
    d
}

// obligation: I-sim-1
#[test]
fn unsynced_data_may_vanish_or_survive_per_sector_at_a_crash() {
    const SECTORS: usize = 8;

    // Lost: only what was synced is left.
    let mut d = overwritten(1, SECTORS, 0xAA, 0xBB);
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("wal/seg")).expect("open");
    assert_eq!(read(&mut d, f, 0, SECTORS * SS), vec![0xAA; SECTORS * SS]);

    // Kept: everything the process wrote is left.
    let mut d = overwritten(1, SECTORS, 0xAA, 0xBB);
    d.crash(CrashPolicy::Keep);
    let f = d.open(p("wal/seg")).expect("open");
    assert_eq!(read(&mut d, f, 0, SECTORS * SS), vec![0xBB; SECTORS * SS]);

    // Per sector, in any subset: some crashes keep a strict subset of the new sectors, and every sector is wholly
    // the old or wholly the new content.
    let mut kept_counts = BTreeSet::new();
    let mut kept_sectors = [false; SECTORS];
    let mut lost_sectors = [false; SECTORS];
    for seed in 0..200 {
        let mut d = overwritten(seed, SECTORS, 0xAA, 0xBB);
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("wal/seg")).expect("open");
        let mut kept = 0;
        for s in 0..SECTORS {
            match uniform(&read(&mut d, f, s * SS, SS)) {
                Some(0xBB) => {
                    kept += 1;
                    kept_sectors[s] = true;
                }
                Some(0xAA) => lost_sectors[s] = true,
                other => panic!("sector {s} holds {other:?}, neither the old nor the new content"),
            }
        }
        kept_counts.insert(kept);
    }
    assert!(
        kept_counts.iter().any(|k| *k > 0 && *k < SECTORS),
        "no crash kept a strict subset of the unsynced sectors: {kept_counts:?}"
    );
    assert!(
        kept_sectors.iter().all(|k| *k),
        "some sector never survived"
    );
    assert!(
        lost_sectors.iter().all(|l| *l),
        "some sector never vanished"
    );
}

// obligation: I-sim-1
#[test]
fn unsynced_growth_of_a_file_may_be_kept_or_lost_at_a_crash() {
    let mut lengths = BTreeSet::new();
    for seed in 0..100 {
        let mut d = disk(seed);
        let f = d.create(p("log")).expect("create");
        d.write_all_at(f, 0, &vec![1u8; SS]).expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("")).expect("sync dir");
        d.write_all_at(f, SS as u64, &vec![2u8; 2 * SS])
            .expect("append");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("log")).expect("open");
        let len = d.len(f).expect("len") as usize;
        assert!(len == SS || len == 3 * SS || len == 2 * SS, "length {len}");
        assert_eq!(read(&mut d, f, 0, SS), vec![1u8; SS], "synced sector");
        lengths.insert(len);
    }
    assert!(lengths.contains(&SS), "growth was never lost: {lengths:?}");
    assert!(
        lengths.contains(&(3 * SS)),
        "growth was never kept: {lengths:?}"
    );

    let mut d = disk(0);
    let f = d.create(p("log")).expect("create");
    d.write_all_at(f, 0, &vec![1u8; SS]).expect("write");
    d.sync_data(f).expect("sync");
    d.sync_dir(p("")).expect("sync dir");
    d.write_all_at(f, SS as u64, &vec![2u8; SS])
        .expect("append");
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("log")).expect("open");
    assert_eq!(
        d.len(f).expect("len"),
        SS as u64,
        "a lost append leaves the synced length"
    );
}

// obligation: I-sim-2
#[test]
fn synced_data_survives_every_crash_on_the_same_healthy_disk() {
    for policy in POLICIES {
        for seed in 0..64 {
            let mut d = disk(seed);
            let f = d.create(p("wal/seg")).expect("create");
            let mut synced = Vec::new();
            for s in 0..4 {
                synced.extend(vec![0x10 + s as u8; SS]);
            }
            d.write_all_at(f, 0, &synced).expect("write");
            d.sync_data(f).expect("sync");
            d.sync_dir(p("wal")).expect("sync dir");
            // Later, unsynced work on the same file must not endanger what was synced.
            d.write_all_at(f, 4 * SS as u64, &vec![0xEE; 4 * SS])
                .expect("unsynced tail");
            let g = d.create(p("wal/other")).expect("create other");
            d.write_all_at(g, 0, &vec![0xDD; SS]).expect("other");

            d.crash(policy);

            let f = d
                .open(p("wal/seg"))
                .expect("a synced, dir-synced file exists after every crash");
            assert!(d.len(f).expect("len") >= 4 * SS as u64);
            assert_eq!(read(&mut d, f, 0, 4 * SS), synced, "{policy:?} seed {seed}");
        }
    }
}

// obligation: I-sim-2
#[test]
fn a_second_crash_never_takes_what_the_first_one_left() {
    let mut d = overwritten(7, 4, 0xAA, 0xBB);
    d.crash(CrashPolicy::Subset);
    let f = d.open(p("wal/seg")).expect("open");
    let after_first = read(&mut d, f, 0, 4 * SS);
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("wal/seg")).expect("open");
    assert_eq!(
        read(&mut d, f, 0, 4 * SS),
        after_first,
        "what survived one crash is durable"
    );
}

// obligation: I-sim-3
#[test]
fn a_rename_without_parent_dir_sync_may_be_undone() {
    let build = |seed: u64| {
        let mut d = disk(seed);
        let f = d.create(p("d/tmp")).expect("create");
        d.write_all_at(f, 0, b"payload").expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("d")).expect("sync dir");
        d.rename(p("d/tmp"), p("d/final")).expect("rename");
        d
    };
    let listing = |d: &SimDisk| d.list(p("d")).expect("list");

    let mut d = build(0);
    assert_eq!(listing(&d), ["final"], "visible before the crash");
    d.crash(CrashPolicy::Lose);
    assert_eq!(listing(&d), ["tmp"], "an unsynced rename is undone");

    let mut d = build(0);
    d.crash(CrashPolicy::Keep);
    assert_eq!(listing(&d), ["final"]);

    let mut seen = BTreeSet::new();
    for seed in 0..64 {
        let mut d = build(seed);
        d.crash(CrashPolicy::Subset);
        seen.insert(listing(&d));
    }
    assert_eq!(
        seen,
        BTreeSet::from([vec!["final".to_owned()], vec!["tmp".to_owned()]]),
        "the rename is undone by some crashes and kept by others, never both or neither"
    );

    // Synced, the rename is durable under every policy; the content is the one synced before it.
    for policy in POLICIES {
        for seed in 0..32 {
            let mut d = build(seed);
            d.sync_dir(p("d")).expect("sync dir");
            d.crash(policy);
            assert_eq!(listing(&d), ["final"], "{policy:?} seed {seed}");
            let f = d.open(p("d/final")).expect("open");
            assert_eq!(read(&mut d, f, 0, 7), b"payload");
        }
    }
}

// obligation: I-sim-3
#[test]
fn a_create_or_remove_without_parent_dir_sync_may_be_undone() {
    // A file whose data is synced but whose directory entry is not may be missing after a crash.
    let mut d = disk(0);
    let f = d.create(p("d/new")).expect("create");
    d.write_all_at(f, 0, b"data").expect("write");
    d.sync_data(f).expect("sync");
    d.crash(CrashPolicy::Lose);
    assert_eq!(d.open(p("d/new")), Err(DiskError::NotFound));

    let mut d = disk(0);
    let f = d.create(p("d/new")).expect("create");
    d.write_all_at(f, 0, b"data").expect("write");
    d.sync_data(f).expect("sync");
    d.crash(CrashPolicy::Keep);
    let f = d.open(p("d/new")).expect("kept");
    assert_eq!(read(&mut d, f, 0, 4), b"data");

    // A removed file whose removal is not synced may reappear with its synced content.
    let build = |seed: u64| {
        let mut d = disk(seed);
        let f = d.create(p("d/old")).expect("create");
        d.write_all_at(f, 0, b"old").expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("d")).expect("sync dir");
        d.remove(p("d/old")).expect("remove");
        d
    };
    let mut d = build(0);
    assert_eq!(d.open(p("d/old")), Err(DiskError::NotFound));
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("d/old")).expect("the removal was undone");
    assert_eq!(read(&mut d, f, 0, 3), b"old");
    let mut d = build(0);
    d.sync_dir(p("d")).expect("sync dir");
    d.crash(CrashPolicy::Lose);
    assert_eq!(d.open(p("d/old")), Err(DiskError::NotFound));
}

// obligation: I-sim-3
#[test]
fn the_namespace_behaves_like_a_posix_directory() {
    let mut d = disk(0);
    let a = d.create(p("d/a")).expect("create");
    d.create(p("d/b")).expect("create");
    d.create(p("e/c")).expect("create");
    assert_eq!(d.create(p("d/a")), Err(DiskError::AlreadyExists));
    assert_eq!(d.open(p("d/missing")), Err(DiskError::NotFound));
    assert_eq!(d.list(p("d")).expect("list"), ["a", "b"]);
    assert_eq!(d.list(p("e")).expect("list"), ["c"]);
    assert_eq!(d.remove(p("d/missing")), Err(DiskError::NotFound));
    assert_eq!(d.rename(p("d/missing"), p("d/x")), Err(DiskError::NotFound));
    assert_eq!(d.open(p("../escape")), Err(DiskError::InvalidPath));

    // A rename over an existing name replaces it and keeps the handle of the renamed file valid.
    d.write_all_at(a, 0, b"A").expect("write");
    d.rename(p("d/a"), p("d/b")).expect("rename over");
    assert_eq!(d.list(p("d")).expect("list"), ["b"]);
    let b = d.open(p("d/b")).expect("open");
    assert_eq!(read(&mut d, b, 0, 1), b"A");
    assert_eq!(read(&mut d, a, 0, 1), b"A", "the handle follows the file");

    d.remove(p("d/b")).expect("remove");
    assert_eq!(d.list(p("d")).expect("list"), Vec::<String>::new());
}

// obligation: I-sim-4
#[test]
fn a_failed_sync_leaves_any_state_and_latches_the_file() {
    let build = |seed: u64| {
        let mut d = disk(seed);
        let f = d.create(p("wal/seg")).expect("create");
        let g = d.create(p("wal/other")).expect("create");
        d.write_all_at(f, 0, &vec![0xAA; 4 * SS]).expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("wal")).expect("sync dir");
        d.write_all_at(f, 0, &vec![0xBB; 4 * SS])
            .expect("overwrite");
        d.fail_next_sync_data(p("wal/seg")).expect("arm");
        (d, f, g)
    };

    let (mut d, f, g) = build(0);
    assert_eq!(d.sync_data(f), Err(DiskError::SyncFailed));
    // The file is latched: the sync is never retried to certify the old write.
    assert_eq!(d.sync_data(f), Err(DiskError::Latched));
    d.write_all_at(f, 0, &[1])
        .expect("a latched file still takes writes");
    assert_eq!(d.sync_data(f), Err(DiskError::Latched));
    // Other files are not affected.
    d.write_all_at(g, 0, b"ok").expect("write other");
    d.sync_data(g).expect("another file syncs");
    // The page cache still shows the written data.
    assert_eq!(read(&mut d, f, SS, SS), vec![0xBB; SS]);

    // The failed sync covered nothing: a crash may lose it all, keep it all, or keep any subset.
    let outcome = |d: &mut SimDisk| -> Vec<u8> {
        let f = d.open(p("wal/seg")).expect("open");
        (0..4)
            .map(|s| uniform(&read(d, f, s * SS, SS)).expect("atomic sectors"))
            .collect()
    };
    let (mut d, f, _) = build(0);
    assert_eq!(d.sync_data(f), Err(DiskError::SyncFailed));
    d.crash(CrashPolicy::Lose);
    assert_eq!(outcome(&mut d), [0xAA; 4]);
    let (mut d, f, _) = build(0);
    assert_eq!(d.sync_data(f), Err(DiskError::SyncFailed));
    d.crash(CrashPolicy::Keep);
    assert_eq!(outcome(&mut d), [0xBB; 4]);
    let mut seen_mixed = false;
    let mut seen_lost = false;
    let mut seen_kept = false;
    for seed in 0..400 {
        let (mut d, f, _) = build(seed);
        assert_eq!(d.sync_data(f), Err(DiskError::SyncFailed));
        d.crash(CrashPolicy::Subset);
        let got = outcome(&mut d);
        seen_lost |= got == [0xAA; 4];
        seen_kept |= got == [0xBB; 4];
        seen_mixed |= got.contains(&0xAA) && got.contains(&0xBB);
    }
    assert!(
        seen_lost && seen_kept && seen_mixed,
        "{seen_lost} {seen_kept} {seen_mixed}"
    );

    // A restart clears the latch: a reopened file syncs again.
    let (mut d, f, _) = build(3);
    assert_eq!(d.sync_data(f), Err(DiskError::SyncFailed));
    d.crash(CrashPolicy::Subset);
    let f = d.open(p("wal/seg")).expect("open");
    d.sync_data(f).expect("a new incarnation syncs");
}

// obligation: I-sim-4
#[test]
fn seeded_sync_errors_latch_the_file_too() {
    let cfg = DiskConfig {
        faults: Faults {
            sync_error_ppm: 1_000_000,
            ..Faults::default()
        },
        ..DiskConfig::default()
    };
    let mut d = SimDisk::standalone(cfg, Seed(5));
    let f = d.create(p("x")).expect("create");
    d.write_all_at(f, 0, b"x").expect("write");
    assert_eq!(d.sync_data(f), Err(DiskError::SyncFailed));
    assert_eq!(d.sync_data(f), Err(DiskError::Latched));
}

// obligation: I-sim-5
#[test]
fn a_misdirected_write_is_seen_at_the_wrong_offset() {
    let mut d = disk(0);
    let f = d.create(p("data")).expect("create");
    d.write_all_at(f, 0, &vec![0u8; 4 * SS]).expect("zero");
    d.sync_data(f).expect("sync");

    d.misdirect_next_write(p("data"), 3 * SS as u64)
        .expect("arm");
    d.write_all_at(f, 0, &vec![0x5A; SS])
        .expect("the write is acknowledged");
    assert_eq!(
        read(&mut d, f, 0, SS),
        vec![0u8; SS],
        "the intended offset is untouched"
    );
    assert_eq!(
        read(&mut d, f, 3 * SS, SS),
        vec![0x5A; SS],
        "the data is at the wrong offset"
    );
    // Only that write was misdirected.
    d.write_all_at(f, SS as u64, &vec![0x6B; SS])
        .expect("write");
    assert_eq!(read(&mut d, f, SS, SS), vec![0x6B; SS]);

    // Seeded: with certainty, a write of one sector never lands where it was aimed.
    let cfg = DiskConfig {
        faults: Faults {
            misdirected_write_ppm: 1_000_000,
            ..Faults::default()
        },
        ..DiskConfig::default()
    };
    for seed in 0..32 {
        let mut d = SimDisk::standalone(cfg.clone(), Seed(seed));
        let f = d.create(p("data")).expect("create");
        d.set_len(f, 8 * SS as u64).expect("preallocate");
        d.write_all_at(f, 2 * SS as u64, &vec![0x77; SS])
            .expect("write");
        assert_eq!(read(&mut d, f, 2 * SS, SS), vec![0u8; SS], "seed {seed}");
        let landed: Vec<usize> = (0..8)
            .filter(|s| read(&mut d, f, s * SS, SS) == vec![0x77; SS])
            .collect();
        assert_eq!(
            landed.len(),
            1,
            "seed {seed}: the data landed in {landed:?}"
        );
    }
}

// obligation: I-sim-5
#[test]
fn a_short_write_stores_a_prefix_and_reports_it() {
    let mut d = disk(0);
    let f = d.create(p("data")).expect("create");
    d.short_next_write(p("data"), 100).expect("arm");
    assert_eq!(
        d.write_all_at(f, 0, &[7u8; SS]),
        Err(DiskError::ShortWrite { written: 100 })
    );
    assert_eq!(
        d.len(f).expect("len"),
        100,
        "only the prefix reached the file"
    );
    assert_eq!(read(&mut d, f, 0, 100), vec![7u8; 100]);
    d.write_all_at(f, 0, &[8u8; 10])
        .expect("the next write is whole");

    let cfg = DiskConfig {
        faults: Faults {
            short_write_ppm: 1_000_000,
            ..Faults::default()
        },
        ..DiskConfig::default()
    };
    let mut lengths = BTreeSet::new();
    for seed in 0..50 {
        let mut d = SimDisk::standalone(cfg.clone(), Seed(seed));
        let f = d.create(p("data")).expect("create");
        match d.write_all_at(f, 0, &[9u8; 1000]) {
            Err(DiskError::ShortWrite { written }) => {
                assert!(written < 1000, "a short write is shorter");
                assert_eq!(d.len(f).expect("len"), written as u64);
                lengths.insert(written);
            }
            other => panic!("expected a short write, got {other:?}"),
        }
    }
    assert!(
        lengths.len() > 10,
        "short lengths vary with the seed: {lengths:?}"
    );
}

// obligation: I-sim-5
#[test]
fn read_errors_and_bit_flips_are_injected_and_a_flip_is_media_damage() {
    let mut d = disk(0);
    let f = d.create(p("data")).expect("create");
    d.write_all_at(f, 0, &vec![0u8; 2 * SS]).expect("write");
    d.sync_data(f).expect("sync");
    d.sync_dir(p("")).expect("sync dir");

    d.fail_next_read(p("data")).expect("arm");
    let mut buf = [0u8; 8];
    assert_eq!(d.read_exact_at(f, 0, &mut buf), Err(DiskError::ReadFailed));
    d.read_exact_at(f, 0, &mut buf)
        .expect("the next read is fine");

    assert_eq!(
        d.read_exact_at(f, 2 * SS as u64 - 4, &mut buf),
        Err(DiskError::UnexpectedEof)
    );

    d.flip_bit(p("data"), 10, 3).expect("flip");
    assert_eq!(read(&mut d, f, 10, 1), [0b1000]);
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("data")).expect("open");
    assert_eq!(
        read(&mut d, f, 10, 1),
        [0b1000],
        "a flipped bit is on the medium and outlives a crash"
    );

    let cfg = DiskConfig {
        faults: Faults {
            read_error_ppm: 1_000_000,
            ..Faults::default()
        },
        ..DiskConfig::default()
    };
    let mut d = SimDisk::standalone(cfg, Seed(1));
    let f = d.create(p("data")).expect("create");
    d.write_all_at(f, 0, b"abc").expect("write");
    assert_eq!(
        d.read_exact_at(f, 0, &mut [0u8; 3]),
        Err(DiskError::ReadFailed)
    );

    let cfg = DiskConfig {
        faults: Faults {
            bit_flip_ppm: 1_000_000,
            ..Faults::default()
        },
        ..DiskConfig::default()
    };
    for seed in 0..16 {
        let mut d = SimDisk::standalone(cfg.clone(), Seed(seed));
        let f = d.create(p("data")).expect("create");
        d.write_all_at(f, 0, &[0u8; 64]).expect("write");
        let got = read(&mut d, f, 0, 64);
        assert_eq!(
            got.iter().map(|b| b.count_ones()).sum::<u32>(),
            1,
            "exactly one bit flipped, seed {seed}"
        );
    }
}

// obligation: I-sim-5
#[test]
fn a_lost_disk_fails_every_call_and_a_replacement_is_empty() {
    let mut d = disk(0);
    let f = d.create(p("d/x")).expect("create");
    d.write_all_at(f, 0, b"precious").expect("write");
    d.sync_data(f).expect("sync");
    d.sync_dir(p("d")).expect("sync dir");

    d.lose_disk();
    assert_eq!(
        d.read_exact_at(f, 0, &mut [0u8; 1]),
        Err(DiskError::DiskLost)
    );
    assert_eq!(d.write_all_at(f, 0, b"x"), Err(DiskError::DiskLost));
    assert_eq!(d.sync_data(f), Err(DiskError::DiskLost));
    assert_eq!(d.sync_dir(p("d")), Err(DiskError::DiskLost));
    assert_eq!(d.open(p("d/x")), Err(DiskError::DiskLost));
    assert_eq!(d.create(p("d/y")), Err(DiskError::DiskLost));
    assert_eq!(d.list(p("d")), Err(DiskError::DiskLost));
    assert_eq!(d.len(f), Err(DiskError::DiskLost));

    d.replace_disk();
    assert_eq!(
        d.list(p("d")).expect("list"),
        Vec::<String>::new(),
        "the replacement is empty"
    );
    assert_eq!(d.open(p("d/x")), Err(DiskError::NotFound));
    assert_eq!(
        d.len(f),
        Err(DiskError::StaleHandle),
        "a handle of the old disk is stale"
    );
    let g = d.create(p("d/x")).expect("create on the replacement");
    d.write_all_at(g, 0, b"new").expect("write");
}

// obligation: I-sim-1
#[test]
fn a_handle_from_before_a_crash_is_stale() {
    let mut d = disk(0);
    let f = d.create(p("x")).expect("create");
    d.sync_dir(p("")).expect("sync dir");
    d.crash(CrashPolicy::Keep);
    assert_eq!(d.len(f), Err(DiskError::StaleHandle));
    assert_eq!(d.write_all_at(f, 0, b"x"), Err(DiskError::StaleHandle));
    assert_eq!(d.sync_data(f), Err(DiskError::StaleHandle));
    d.open(p("x")).expect("reopen");
}

// obligation: I-sim-6
#[test]
fn unwritten_preallocated_sectors_read_as_zero() {
    let mut d = disk(0);
    let f = d.create(p("seg")).expect("create");
    d.set_len(f, 8 * SS as u64).expect("preallocate");
    assert_eq!(d.len(f).expect("len"), 8 * SS as u64);
    assert_eq!(read(&mut d, f, 0, 8 * SS), vec![0u8; 8 * SS]);

    d.write_all_at(f, 2 * SS as u64, &vec![0x77; SS])
        .expect("write");
    for s in (0..8).filter(|s| *s != 2) {
        assert_eq!(read(&mut d, f, s * SS, SS), vec![0u8; SS], "sector {s}");
    }

    // Also after a crash: a sector the crash does not give back is zeros, never leftover bytes.
    for seed in 0..64 {
        let mut d = disk(seed);
        let f = d.create(p("seg")).expect("create");
        d.set_len(f, 8 * SS as u64).expect("preallocate");
        d.write_all_at(f, 2 * SS as u64, &vec![0x77; SS])
            .expect("write");
        d.sync_dir(p("")).expect("sync dir");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("seg")).expect("open");
        let len = d.len(f).expect("len") as usize;
        assert!(len == 0 || len == 8 * SS, "length {len}");
        for s in 0..len / SS {
            let got = read(&mut d, f, s * SS, SS);
            assert!(
                got == vec![0u8; SS] || (s == 2 && got == vec![0x77; SS]),
                "seed {seed} sector {s}"
            );
        }
    }

    // Truncating and growing again does not bring old bytes back.
    let mut d = disk(0);
    let f = d.create(p("seg")).expect("create");
    d.write_all_at(f, 0, &vec![0xFF; 2 * SS]).expect("write");
    d.sync_data(f).expect("sync");
    d.set_len(f, 100).expect("shrink");
    d.set_len(f, 2 * SS as u64).expect("grow");
    assert_eq!(read(&mut d, f, 0, 100), vec![0xFF; 100]);
    assert_eq!(read(&mut d, f, 100, 2 * SS - 100), vec![0u8; 2 * SS - 100]);
}

// obligation: I-sim-6
#[test]
fn a_write_beyond_the_end_zero_fills_the_gap() {
    let mut d = disk(0);
    let f = d.create(p("seg")).expect("create");
    d.write_all_at(f, 3 * SS as u64, b"tail").expect("write");
    assert_eq!(d.len(f).expect("len"), 3 * SS as u64 + 4);
    assert_eq!(read(&mut d, f, 0, 3 * SS), vec![0u8; 3 * SS]);
}

// obligation: I-sim-12
#[test]
fn a_sector_write_is_atomic_at_a_crash() {
    for sector_size in [512usize, 4096] {
        let cfg = DiskConfig {
            sector_size,
            ..DiskConfig::default()
        };
        let sectors = 6;
        let mut shapes = BTreeSet::new();
        for seed in 0..200 {
            let mut d = SimDisk::standalone(cfg.clone(), Seed(seed));
            let f = d.create(p("seg")).expect("create");
            d.write_all_at(f, 0, &vec![0xAA; sectors * sector_size])
                .expect("write");
            d.sync_data(f).expect("sync");
            d.sync_dir(p("")).expect("sync dir");
            // One write that spans every sector, with a different byte per sector, and a sub-sector write.
            let mut new = Vec::new();
            for s in 0..sectors {
                new.extend(vec![0xB0 + s as u8; sector_size]);
            }
            d.write_all_at(f, 0, &new).expect("overwrite");
            d.crash(CrashPolicy::Subset);
            let f = d.open(p("seg")).expect("open");
            let mut shape = Vec::new();
            for s in 0..sectors {
                let got = read(&mut d, f, s * sector_size, sector_size);
                let value = uniform(&got).unwrap_or_else(|| {
                    panic!("sector {s} is torn at size {sector_size}, seed {seed}")
                });
                assert!(
                    value == 0xAA || value == 0xB0 + s as u8,
                    "sector {s}: {value:#x}"
                );
                shape.push(value == 0xAA);
            }
            shapes.insert(shape);
        }
        assert!(
            shapes.len() > 8,
            "sectors survive independently: {} shapes",
            shapes.len()
        );
    }

    // A write inside one sector is atomic as the merged sector.
    let mut merged_seen = false;
    let mut old_seen = false;
    for seed in 0..100 {
        let mut d = disk(seed);
        let f = d.create(p("seg")).expect("create");
        d.write_all_at(f, 0, &vec![0xAA; SS]).expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("")).expect("sync dir");
        d.write_all_at(f, 100, &[0xCC; 50])
            .expect("sub-sector write");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("seg")).expect("open");
        let got = read(&mut d, f, 0, SS);
        let mut merged = vec![0xAA; SS];
        merged[100..150].fill(0xCC);
        if got == merged {
            merged_seen = true;
        } else {
            assert_eq!(got, vec![0xAA; SS], "neither old nor merged, seed {seed}");
            old_seen = true;
        }
    }
    assert!(merged_seen && old_seen);
}

// obligation: I-sim-12
#[test]
fn tearing_inside_a_sector_can_be_enabled_for_negative_tests_and_never_touches_synced_sectors() {
    let cfg = DiskConfig {
        tear_within_sector: true,
        ..DiskConfig::default()
    };
    let mut torn = 0;
    for seed in 0..200 {
        let mut d = SimDisk::standalone(cfg.clone(), Seed(seed));
        let f = d.create(p("seg")).expect("create");
        d.write_all_at(f, 0, &vec![0xAA; 2 * SS]).expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("")).expect("sync dir");
        // Sector 0 is rewritten and not synced; sector 1 stays synced.
        d.write_all_at(f, 0, &vec![0xBB; SS]).expect("overwrite");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("seg")).expect("open");
        assert_eq!(
            read(&mut d, f, SS, SS),
            vec![0xAA; SS],
            "a synced sector is never torn"
        );
        let first = read(&mut d, f, 0, SS);
        if uniform(&first).is_none() {
            torn += 1;
            assert!(
                first.iter().all(|b| *b == 0xAA || *b == 0xBB),
                "a tear mixes old and new bytes"
            );
        }
    }
    assert!(torn > 10, "a tearing disk tears: {torn} of 200");

    // Without the option, never.
    for seed in 0..200 {
        let mut d = overwritten(seed, 1, 0xAA, 0xBB);
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("wal/seg")).expect("open");
        assert!(uniform(&read(&mut d, f, 0, SS)).is_some(), "seed {seed}");
    }
}

// obligation: I-sim-10
#[test]
fn bytes_submitted_counts_every_byte_handed_to_the_disk() {
    let mut d = disk(0);
    let f = d.create(p("x")).expect("create");
    assert_eq!(d.bytes_submitted(), 0);
    d.write_all_at(f, 0, &[1u8; 10]).expect("write");
    d.write_all_at(f, 10, &[2u8; SS]).expect("write");
    assert_eq!(d.bytes_submitted(), 10 + SS as u64);

    // Reads, syncs and metadata calls submit nothing.
    read(&mut d, f, 0, 10);
    d.sync_data(f).expect("sync");
    d.set_len(f, 5).expect("set_len");
    assert_eq!(d.bytes_submitted(), 10 + SS as u64);

    // A short write submitted all of its bytes; a crash does not reset the account.
    d.short_next_write(p("x"), 3).expect("arm");
    assert!(d.write_all_at(f, 0, &[3u8; 300]).is_err());
    assert_eq!(d.bytes_submitted(), 10 + SS as u64 + 300);
    d.crash(CrashPolicy::Lose);
    assert_eq!(d.bytes_submitted(), 10 + SS as u64 + 300);

    // A write the disk refuses submits nothing.
    d.lose_disk();
    let _ = d.write_all_at(f, 0, &[0u8; 50]);
    assert_eq!(d.bytes_submitted(), 10 + SS as u64 + 300);
}

/// `a/x` ("one") is renamed to `b/x`, then a new `a/x` ("two") is created and its data synced; nothing else is.
fn name_reuse(policy_seed: u64) -> SimDisk {
    let mut d = disk(policy_seed);
    let f = d.create(p("a/x")).expect("create");
    d.write_all_at(f, 0, b"one").expect("write");
    d.sync_data(f).expect("sync");
    d.sync_dir(p("a")).expect("sync dir");
    d.rename(p("a/x"), p("b/x")).expect("rename");
    let g = d.create(p("a/x")).expect("create again");
    d.write_all_at(g, 0, b"two").expect("write");
    d.sync_data(g).expect("sync");
    d
}

fn content(d: &mut SimDisk, path: &str) -> Option<Vec<u8>> {
    let f = d.open(p(path)).ok()?;
    let len = d.len(f).expect("len") as usize;
    Some(read(d, f, 0, len))
}

// obligation: I-sim-3
#[test]
fn syncing_both_parents_makes_a_rename_and_the_name_reused_after_it_durable_in_either_order() {
    for order in [["a", "b"], ["b", "a"]] {
        for policy in POLICIES {
            for seed in 0..16 {
                let mut d = name_reuse(seed);
                for dir in order {
                    d.sync_dir(p(dir)).expect("sync dir");
                }
                d.crash(policy);
                assert_eq!(
                    content(&mut d, "a/x").as_deref(),
                    Some(&b"two"[..]),
                    "{order:?} {policy:?} seed {seed}: the new a/x is durable once both parents are synced"
                );
                assert_eq!(
                    content(&mut d, "b/x").as_deref(),
                    Some(&b"one"[..]),
                    "{order:?} {policy:?} seed {seed}"
                );
            }
        }
    }
}

// obligation: I-sim-3
#[test]
fn a_namespace_change_that_depends_on_an_unsynced_one_is_not_made_durable_alone() {
    // Only `a` is synced: the rename (which also needs `b`) is still pending, and the create of the reused name
    // depends on it, so a crash that loses the pending operations shows the old file under the old name.
    let mut d = name_reuse(0);
    d.sync_dir(p("a")).expect("sync dir");
    d.crash(CrashPolicy::Lose);
    assert_eq!(content(&mut d, "a/x").as_deref(), Some(&b"one"[..]));
    assert_eq!(content(&mut d, "b/x"), None);

    let mut d = name_reuse(0);
    d.sync_dir(p("a")).expect("sync dir");
    d.crash(CrashPolicy::Keep);
    assert_eq!(content(&mut d, "a/x").as_deref(), Some(&b"two"[..]));
    assert_eq!(content(&mut d, "b/x").as_deref(), Some(&b"one"[..]));

    // Any subset is one of the coherent states, and every one of them shows up.
    let mut seen = BTreeSet::new();
    for seed in 0..200 {
        let mut d = name_reuse(seed);
        d.sync_dir(p("a")).expect("sync dir");
        d.crash(CrashPolicy::Subset);
        seen.insert((content(&mut d, "a/x"), content(&mut d, "b/x")));
    }
    let one = Some(b"one".to_vec());
    let two = Some(b"two".to_vec());
    assert_eq!(
        seen,
        BTreeSet::from([(one.clone(), None), (None, one.clone()), (two, one),])
    );
}

// obligation: I-sim-5
#[test]
fn a_bit_flipped_in_an_extended_zero_sector_is_media_damage_once_the_extension_survives() {
    let build = || {
        let mut d = disk(0);
        let f = d.create(p("x")).expect("create");
        d.sync_dir(p("")).expect("sync dir");
        d.set_len(f, SS as u64).expect("extend");
        d.flip_bit(p("x"), 10, 3).expect("flip");
        (d, f)
    };
    // The extension is kept: so is the damage in it.
    let (mut d, _) = build();
    d.crash(CrashPolicy::Keep);
    let f = d.open(p("x")).expect("open");
    assert_eq!(read(&mut d, f, 10, 1), [0b1000]);
    // Synced after the flip: it is on the medium and outlives a crash that loses everything unsynced.
    let (mut d, f) = build();
    d.sync_data(f).expect("sync");
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("x")).expect("open");
    assert_eq!(d.len(f).expect("len"), SS as u64);
    assert_eq!(read(&mut d, f, 10, 1), [0b1000]);
}

// obligation: I-sim-1
#[test]
fn many_unsynced_overwrites_of_one_sector_keep_every_intermediate_outcome_possible() {
    // A frontier slot rewritten many times between syncs: a crash may leave the synced content or any write.
    let mut seen = BTreeSet::new();
    for seed in 0..600 {
        let mut d = disk(seed);
        let f = d.create(p("slot")).expect("create");
        d.write_all_at(f, 0, &vec![0u8; SS]).expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("")).expect("sync dir");
        for v in 1..=40u8 {
            d.write_all_at(f, 0, &vec![v; SS]).expect("overwrite");
        }
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("slot")).expect("open");
        seen.insert(uniform(&read(&mut d, f, 0, SS)).expect("atomic sector"));
    }
    for v in [0u8, 1, 2, 20, 39, 40] {
        assert!(
            seen.contains(&v),
            "the outcome {v} was never possible: {seen:?}"
        );
    }
}

#[test]
fn pkg2_bit_flip_in_extended_unwritten_sector_survives_subset_crashes_when_extension_survives() {
    let mut kept_extension = 0usize;
    for seed in 0..64 {
        let mut d = disk(seed);
        let f = d.create(p("x")).expect("create");
        d.sync_dir(p("")).expect("sync dir");
        d.set_len(f, SS as u64).expect("extend");
        d.flip_bit(p("x"), 10, 3).expect("flip");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("x")).expect("open");
        if d.len(f).expect("len") == SS as u64 {
            kept_extension += 1;
            assert_eq!(
                read(&mut d, f, 10, 1),
                [0b1000],
                "seed {seed}: media damage vanished even though the extended sector survived"
            );
        }
    }
    assert!(kept_extension > 0, "at least one seed kept the extension");

    // Same when the file already had a non-sector-aligned synced prefix and was extended within the same sector.
    let mut kept_partial = 0usize;
    for seed in 0..64 {
        let mut d = disk(seed);
        let f = d.create(p("y")).expect("create");
        d.write_all_at(f, 0, &[0x55; 100]).expect("write");
        d.sync_data(f).expect("sync");
        d.sync_dir(p("")).expect("sync dir");
        d.set_len(f, SS as u64).expect("extend");
        d.flip_bit(p("y"), 200, 5).expect("flip");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("y")).expect("open");
        if d.len(f).expect("len") == SS as u64 {
            kept_partial += 1;
            assert_eq!(
                read(&mut d, f, 200, 1),
                [1 << 5],
                "seed {seed}: media damage past non-sector-aligned synced length vanished"
            );
        }
    }
    assert!(kept_partial > 0, "at least one seed kept partial extension");
}

#[test]
fn pkg2_review_bit_flip_truncate_reextend_and_torn_sector() {
    // set_len(SS) -> flip -> set_len(0) -> set_len(SS) -> sync_data() must leave zeroed sector,
    // and crash(Subset) with tear_within_sector must never lose media damage on surviving extended sector.
    let mut d = disk(7);
    let f = d.create(p("z")).expect("create");
    d.sync_dir(p("")).expect("sync dir");
    d.set_len(f, SS as u64).expect("extend");
    d.flip_bit(p("z"), 10, 3).expect("flip");
    d.set_len(f, 0).expect("truncate");
    d.set_len(f, SS as u64).expect("re-extend");
    d.sync_data(f).expect("sync");
    d.crash(CrashPolicy::Lose);
    let f = d.open(p("z")).expect("open");
    assert_eq!(
        read(&mut d, f, 10, 1),
        [0],
        "truncate+re-extend+sync must persist zero-filled sector"
    );

    let mut torn_kept = 0usize;
    for seed in 0..64 {
        let cfg = DiskConfig {
            tear_within_sector: true,
            ..DiskConfig::default()
        };
        let mut d = SimDisk::standalone(cfg, Seed(seed));
        let f = d.create(p("t")).expect("create");
        d.sync_dir(p("")).expect("sync dir");
        d.set_len(f, SS as u64).expect("extend");
        d.flip_bit(p("t"), 10, 3).expect("flip");
        d.crash(CrashPolicy::Subset);
        let f = d.open(p("t")).expect("open");
        if d.len(f).expect("len") == SS as u64 {
            torn_kept += 1;
            assert_eq!(read(&mut d, f, 10, 1), [0b1000], "seed {seed}: torn flip");
        }
    }
    assert!(torn_kept > 0);
}
