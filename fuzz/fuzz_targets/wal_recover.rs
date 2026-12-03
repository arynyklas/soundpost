//! WAL recovery over arbitrary bytes: a valid WAL is written (from the input), its files are damaged (from the input),
//! and `recover` and `open` must not panic and must keep the proven-boundary rule.
//!
//! The input drives: the sector size, the segment size, the batches of entries and hard states, then one of two modes.
//!
//! * Tail mode: only what lies beyond the proven prefix is added (garbage after the last certified frame, whole frames
//!   copied from the log, later segment files). `open` must succeed with exactly the proven prefix of the clean log,
//!   leave no byte beyond it, and be idempotent: no torn tail is ever corruption and no proven frame is ever dropped.
//! * Damage mode: arbitrary edits of the frontier file and the segments (bit flips, words, truncation, extension,
//!   removal), with the frontier and frame checksums repaired half of the time so the field checks run. `recover` must
//!   not change the disk; `open` must either fail and leave every file as it was, or succeed with a proven prefix whose
//!   files hold exactly it, whose frames read back by locator, and that a second `open` finds unchanged.
#![no_main]

use std::collections::BTreeMap;
use std::path::Path;

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use sp_durablefs::{DurableDisk, NoCrash};
use sp_fuzz::edit;
use sp_sim::{Disk, DiskConfig, DiskError, Seed, SimDisk};
use sp_storage::wal::{
    CoreConfig, CreateParams, FRAME_MAGIC, HEADER_LEN, HardState, Input, Locator, MAX_PAYLOAD,
    Proven, REGION, Recovered, WalCore, WalDriver, WalPaths, crc32c, create, frame_len, open,
    parse_segment_name, read_frame, recover, slot_offset,
};

const GROUP: u64 = 7;
const GENERATION: u64 = 3;

fn paths() -> WalPaths {
    WalPaths::new("w/wal-3")
}

fn read_all<D: DurableDisk>(disk: &mut D, path: &Path) -> Option<Vec<u8>> {
    let file = match disk.open(path) {
        Ok(file) => file,
        Err(DiskError::NotFound) => return None,
        Err(e) => panic!("open {}: {e}", path.display()),
    };
    let len = disk.len(file).expect("len");
    let mut buf = vec![0u8; usize::try_from(len).expect("a small file")];
    disk.read_exact_at(file, 0, &mut buf).expect("read");
    disk.close(file);
    Some(buf)
}

fn snapshot<D: DurableDisk>(disk: &mut D) -> BTreeMap<String, Vec<u8>> {
    let p = paths();
    let mut out = BTreeMap::new();
    for name in disk.list(p.dir()).expect("list") {
        let bytes = read_all(disk, &p.dir().join(&name)).expect("listed file exists");
        out.insert(name, bytes);
    }
    out
}

fn write_at<D: DurableDisk>(disk: &mut D, path: &Path, offset: u64, data: &[u8]) {
    let file = disk.open(path).expect("open");
    disk.write_all_at(file, offset, data).expect("write");
    disk.close(file);
}

fn put<D: DurableDisk>(disk: &mut D, path: &Path, bytes: &[u8]) {
    match disk.open(path) {
        Ok(file) => {
            disk.set_len(file, 0).expect("truncate");
            disk.write_all_at(file, 0, bytes).expect("write");
            disk.close(file);
        }
        Err(DiskError::NotFound) => {
            let file = disk.create(path).expect("create");
            disk.write_all_at(file, 0, bytes).expect("write");
            disk.close(file);
        }
        Err(e) => panic!("open {}: {e}", path.display()),
    }
}

/// Repairs the checksums of the frontier records and of every frame header and payload that lies whole in its file.
fn repair<D: DurableDisk>(disk: &mut D, unit: u32) {
    let p = paths();
    if let Some(mut frontier) = read_all(disk, &p.frontier()) {
        for n in 0..3u64 {
            let at = (n * REGION) as usize;
            if frontier.len() >= at + 128 {
                let checksum = crc32c(&frontier[at..at + 124]);
                frontier[at + 124..at + 128].copy_from_slice(&checksum.to_le_bytes());
            }
        }
        put(disk, &p.frontier(), &frontier);
    }
    for name in disk.list(p.dir()).expect("list") {
        let Some(segment) = parse_segment_name(&name) else {
            continue;
        };
        let Some(mut bytes) = read_all(disk, &p.segment(segment)) else {
            continue;
        };
        let mut at = 0usize;
        while at + HEADER_LEN <= bytes.len() && bytes[at..at + 4] == FRAME_MAGIC {
            let length = u32::from_le_bytes(bytes[at + 12..at + 16].try_into().expect("four"));
            let size = usize::try_from(frame_len(length.min(MAX_PAYLOAD), unit)).expect("small");
            if length > MAX_PAYLOAD || at + HEADER_LEN + length as usize > bytes.len() {
                break;
            }
            let mut covered = bytes[at..at + 8].to_vec();
            covered.extend_from_slice(&[0; 4]);
            covered.extend_from_slice(&bytes[at + 12..at + HEADER_LEN]);
            covered.extend_from_slice(&bytes[at + HEADER_LEN..at + HEADER_LEN + length as usize]);
            let checksum = crc32c(&covered);
            bytes[at + 8..at + 12].copy_from_slice(&checksum.to_le_bytes());
            at += size;
        }
        put(disk, &p.segment(segment), &bytes);
    }
}

fn assert_proven_files<D: DurableDisk>(disk: &mut D, rec: &Recovered) {
    let p = paths();
    let tail = read_all(disk, &p.segment(rec.proven.tail_segment)).map(|bytes| bytes.len() as u64);
    assert_eq!(
        tail,
        Some(rec.proven.tail_offset),
        "the tail segment holds the proven prefix and nothing else"
    );
    for name in disk.list(p.dir()).expect("list") {
        if let Some(n) = parse_segment_name(&name) {
            assert!(
                n <= rec.proven.tail_segment,
                "segment {n} beyond the prefix"
            );
        }
    }
    if let Some(last) = &rec.proven.last {
        let locator: Locator = last.locator;
        let frame = read_frame(disk, &p, rec.proven.unit, &locator).expect("the last frame reads");
        assert_eq!(frame.index, last.locator.index);
        assert_eq!(frame.checksum, last.checksum);
    }
}

fn written(u: &mut Unstructured<'_>, disk: &mut SimDisk, segment_bytes: u64) -> Proven {
    let base_index = u.int_in_range(0..=3u64).unwrap_or(0);
    let base_term = if base_index == 0 { 0 } else { 1 };
    let hard_state = HardState {
        term: u.int_in_range(0..=3u64).unwrap_or(0),
        vote: u.int_in_range(0..=3u64).unwrap_or(0),
        commit: u.int_in_range(0..=base_index).unwrap_or(0),
    };
    let p = paths();
    let proven = create(
        disk,
        &p,
        &CreateParams {
            group: GROUP,
            generation: GENERATION,
            base_index,
            base_term,
            hard_state,
        },
    )
    .expect("a WAL is created on a fresh disk");
    let mut core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes,
        },
        &proven,
    );
    let mut driver = WalDriver::new(p, NoCrash);
    let mut index = base_index + 1;
    let mut term = base_term.max(1);
    for _ in 0..u.int_in_range(0..=6u8).unwrap_or(0) {
        let mut inputs = Vec::new();
        for _ in 0..u.int_in_range(1..=3u8).unwrap_or(1) {
            if u.ratio(1, 4).unwrap_or(false) {
                term += u64::from(u.ratio(1, 3).unwrap_or(false));
                inputs.push(Input::HardState(HardState {
                    term,
                    vote: u.int_in_range(0..=3u64).unwrap_or(0),
                    commit: u.int_in_range(0..=index.saturating_sub(1)).unwrap_or(0),
                }));
            } else {
                let len = u.int_in_range(0..=700usize).unwrap_or(0);
                let payload = u.bytes(len).unwrap_or(&[]).to_vec();
                inputs.push(Input::Entry {
                    index,
                    term,
                    payload,
                });
                index += 1;
            }
        }
        match core.append(inputs) {
            Ok((_, actions)) => {
                driver.drain(disk, &mut core, actions);
            }
            Err(_) => break,
        }
    }
    driver.close(disk);
    proven
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let sector = if u.ratio(1, 2).unwrap_or(false) {
        512
    } else {
        4096
    };
    let segment_bytes = [4096u64, 8192, 16384, 65536][u.choose_index(4).unwrap_or(0)];
    let mut disk = SimDisk::standalone(
        DiskConfig {
            sector_size: sector,
            ..DiskConfig::default()
        },
        Seed(1),
    );
    let _ = written(&mut u, &mut disk, segment_bytes);
    let p = paths();
    let clean = open(&mut disk, &p, GROUP, GENERATION).expect("a clean WAL opens");
    let unit = clean.proven.unit;

    if u.ratio(1, 2).unwrap_or(false) {
        // tail mode: add only what lies beyond the proven prefix
        let segment = p.segment(clean.proven.tail_segment);
        let mut tail = read_all(&mut disk, &segment).expect("the tail segment exists");
        let more = u.int_in_range(0..=3u8).unwrap_or(0);
        for _ in 0..more {
            let junk: Vec<u8> = if u.ratio(1, 2).unwrap_or(false) && !tail.is_empty() {
                // a copy of bytes of the log itself: whole frames that are valid somewhere else
                let from = u.choose_index(tail.len()).unwrap_or(0);
                let len = u.int_in_range(0..=2048usize).unwrap_or(0);
                tail[from..].iter().take(len).copied().collect()
            } else {
                let len = u.int_in_range(0..=2048usize).unwrap_or(0);
                u.bytes(len).unwrap_or(&[]).to_vec()
            };
            write_at(&mut disk, &segment, tail.len() as u64, &junk);
            tail.extend_from_slice(&junk);
        }
        for n in 1..=u.int_in_range(0..=2u64).unwrap_or(0) {
            let len = u.int_in_range(0..=1024usize).unwrap_or(0);
            let junk = u.bytes(len).unwrap_or(&[]).to_vec();
            put(&mut disk, &p.segment(clean.proven.tail_segment + n), &junk);
        }
        let before = snapshot(&mut disk);
        let viewed =
            recover(&mut disk, &p, GROUP, GENERATION).expect("beyond the prefix is no corruption");
        assert_eq!(snapshot(&mut disk), before, "recover reads only");
        assert_eq!(
            viewed.proven, clean.proven,
            "the proven prefix is the clean one"
        );
        let rec =
            open(&mut disk, &p, GROUP, GENERATION).expect("beyond the prefix is no corruption");
        assert_eq!(
            rec.proven, clean.proven,
            "the proven prefix is the clean one"
        );
        assert_eq!(rec.truncated, viewed.truncated);
        assert_proven_files(&mut disk, &rec);
        let again = open(&mut disk, &p, GROUP, GENERATION).expect("a recovered WAL opens");
        assert_eq!(again.proven, rec.proven);
        assert!(
            again.truncated.is_empty(),
            "the second open has nothing to cut"
        );
        return;
    }

    // damage mode
    let mut names: Vec<String> = disk.list(p.dir()).expect("list");
    names.sort();
    for _ in 0..u.int_in_range(1..=4u8).unwrap_or(1) {
        let name = names[u.choose_index(names.len()).unwrap_or(0)].clone();
        let path = p.dir().join(&name);
        let Some(mut bytes) = read_all(&mut disk, &path) else {
            continue;
        };
        if u.ratio(1, 8).unwrap_or(false) {
            disk.remove(&path).expect("remove");
            continue;
        }
        if u.ratio(1, 3).unwrap_or(false) && name == "frontier" {
            // a damaged slot: edit inside one record block
            let slot = u.int_in_range(0..=1u8).unwrap_or(0);
            let at = slot_offset(slot) as usize;
            if bytes.len() >= at + 128 {
                let mut record = bytes[at..at + 128].to_vec();
                let i = u.choose_index(124).unwrap_or(0);
                record[i] ^= 1 << u.int_in_range(0..=7u8).unwrap_or(0);
                bytes[at..at + 128].copy_from_slice(&record);
            }
        } else {
            edit(&mut bytes, &mut u);
        }
        put(&mut disk, &path, &bytes);
    }
    if u.ratio(1, 2).unwrap_or(false) {
        repair(&mut disk, unit);
    }
    let before = snapshot(&mut disk);
    let viewed = recover(&mut disk, &p, GROUP, GENERATION);
    assert_eq!(snapshot(&mut disk), before, "recover reads only");
    match open(&mut disk, &p, GROUP, GENERATION) {
        Err(_) => {
            assert!(viewed.is_err(), "open fails when recover does");
            assert_eq!(
                snapshot(&mut disk),
                before,
                "a refused open changes nothing"
            );
        }
        Ok(rec) => {
            assert_eq!(
                Ok(&rec.proven),
                viewed.as_ref().map(|v| &v.proven).map_err(|_| ())
            );
            assert_proven_files(&mut disk, &rec);
            let again = open(&mut disk, &p, GROUP, GENERATION).expect("a recovered WAL opens");
            assert_eq!(again.proven, rec.proven);
            assert!(
                again.truncated.is_empty(),
                "the second open has nothing to cut"
            );
        }
    }
});
