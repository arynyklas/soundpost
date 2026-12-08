//! Cuts: sealing the window into segments of a new generation, what it costs, and what a segment is (Task 1.6).

mod group_support;

use std::path::Path;
use std::time::{Duration, Instant};

use group_support::*;
use sp_model::{Id, RouteSlot, Signal, Value};
use sp_sim::Disk;
use sp_storage::receipt::ReceiptRequest;
use sp_storage::segment::{self, Segment, index_key};

/// Appends `n` one-sample batches to `s`, numbered from `first`: distinct times, series cycling over eight.
fn commands(engine: &E, t: &Tenant, s: RouteSlot, first: u64, n: u64) {
    for no in first..first + n {
        let b = one(t, s, no, (no % 8) as usize, 1_000 + no as i64, no);
        applied(engine.append(&ctx(), &t.scope(), &b));
    }
}

/// The report of a cut after `before` commands, then `new` more commands and a second cut.
fn second_cut(before: u64, new: u64) -> sp_storage::cut::CutReport {
    let rig = Rig::new(200 + before);
    let t = Tenant::new();
    let s = slot(20);
    let engine = rig.open(&[20], limits(), 1);
    commands(&engine, &t, s, 0, before);
    let first = engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("something to seal");
    assert_eq!(first.cut, before);
    assert_eq!(
        first.frames_read, before,
        "the first cut reads every command since the start"
    );
    commands(&engine, &t, s, before, new);
    let second = engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("something to seal");
    engine.close().expect("close");
    second
}

// obligation: O110-7
#[test]
fn bytes_written_per_cut_are_proportional_to_new_commands_not_window_size() {
    let small = second_cut(100, 10);
    let large = second_cut(4_000, 10);
    eprintln!(
        "bytes of a cut of 10 new commands: after 100 commands {}, after 4,000 commands {}",
        small.bytes_written, large.bytes_written
    );
    let (lo, hi) = (
        small.bytes_written.min(large.bytes_written) as f64,
        small.bytes_written.max(large.bytes_written) as f64,
    );
    assert!(lo > 0.0, "a cut writes something");
    assert!(
        hi / lo < 1.25,
        "the bytes of a cut grew with the window: {} versus {}",
        small.bytes_written,
        large.bytes_written
    );
}

// obligation: O110-6
#[test]
fn sealing_a_window_reads_at_most_the_commands_since_the_last_cut() {
    let large = second_cut(500, 10);
    assert_eq!(
        large.frames_read, 10,
        "the second cut read the 10 new commands only"
    );
    // one frame per command: a frame is a header, the batch and padding to the sector
    assert!(
        large.bytes_read <= 10 * 1024,
        "read {} bytes",
        large.bytes_read
    );
    // 44 and 500 are the same number modulo the eight series: the same ten series keys (their names differ in length),
    // so a difference in what is read could only come from the window, not from the key names
    let small = second_cut(44, 10);
    assert_eq!(small.frames_read, 10);
    assert_eq!(
        small.bytes_read, large.bytes_read,
        "the cost does not depend on the window"
    );
}

// obligation: O110-7
#[test]
fn cuts_of_different_slots_are_staggered() {
    let rig = Rig::new(201);
    let t = Tenant::new();
    let slots: [u16; 8] = [0, 8, 16, 24, 32, 40, 48, 56];
    let mut config = limits();
    config.cut_commands = 40;
    let engine = rig.open(&slots, config, 1);
    // the same load on every slot, round robin, so that unstaggered groups would cut at the same entry
    for round in 0..45u64 {
        for s in slots {
            let s = slot(s);
            let b = one(
                &t,
                s,
                round,
                (round % 8) as usize,
                1_000 + round as i64,
                round,
            );
            applied(engine.append(&ctx(), &t.scope(), &b));
        }
    }
    engine.flush(&ctx()).expect("flush");
    // every group cut once; wait for the cuts the loops scheduled
    let deadline = Instant::now() + Duration::from_secs(30);
    while engine.cuts().len() < slots.len() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let cuts = engine.cuts();
    let mut first_cut = std::collections::BTreeMap::new();
    for (s, report) in &cuts {
        first_cut.entry(s.get()).or_insert(report.cut);
    }
    assert_eq!(first_cut.len(), slots.len(), "every slot cut: {cuts:?}");
    let mut at: Vec<u64> = first_cut.values().copied().collect();
    let all = at.clone();
    at.sort_unstable();
    at.dedup();
    assert_eq!(
        at.len(),
        all.len(),
        "two slots cut at the same entry: {first_cut:?}"
    );
    // the staggering spreads the first cuts over a fifth of the interval or more
    assert!(
        at[at.len() - 1] - at[0] >= 8,
        "the first cuts are bunched: {first_cut:?}"
    );
    engine.close().expect("close");
}

/// The path of the segment files the first generation above the creation one holds, with their bytes (the manifest
/// segments of the generation root are not segment files).
fn segment_files(rig: &Rig, slot_dir: &str) -> Vec<(String, Vec<u8>)> {
    rig.disk.with(|d| {
        let mut out = Vec::new();
        let root = Path::new(slot_dir);
        // the files live in `gen-<n>` directories of the domain; the simulator has implicit directories, so list the
        // candidates by their name
        for n in 1..16u64 {
            let dir = root.join(format!("gen-{n:020}"));
            for name in d
                .list(&dir)
                .unwrap_or_default()
                .into_iter()
                .filter(|name| name != sp_durablefs::MANIFEST_FILE)
            {
                let path = dir.join(&name);
                let file = d.open(&path).expect("open");
                let len = d.len(file).expect("len") as usize;
                let mut bytes = vec![0u8; len];
                d.read_exact_at(file, 0, &mut bytes).expect("read");
                out.push((format!("gen-{n:020}/{name}"), bytes));
            }
        }
        out
    })
}

// obligation: D7.3-1
#[test]
fn a_segment_header_carries_its_version_scope_bounds_rows_class_policy_encoding_and_checksums() {
    let rig = Rig::new(202);
    let t = Tenant::new();
    let s = slot(21);
    let engine = rig.open(&[21], limits(), 1);
    let scope = t.scope_at(5);
    for i in 0..6u64 {
        let mut b = one(&t, s, i + 1, 0, 1_000 + i as i64, i + 1);
        b.policy_epoch = 5;
        applied(engine.append(&ctx(), &scope, &b));
    }
    let report = engine.cut_now(&ctx(), s).expect("cut").expect("sealed");
    engine.close().expect("close");
    let files = segment_files(&rig, "data/g21");
    assert_eq!(files.len(), report.files.len());
    let (name, bytes) = &files[0];
    let (header, rows) = segment::decode(bytes).expect("a valid segment");
    assert_eq!(header.version, segment::SEGMENT_VERSION);
    assert_eq!(header.org, t.org);
    assert_eq!(header.project, t.project);
    assert_eq!(header.kind, Signal::Metric);
    assert_eq!(header.source_class, 2, "the source class of the batches");
    assert_eq!(header.policy_epoch, 5, "the policy revision of the batches");
    assert_eq!(header.encoding, segment::ENCODING_ROWS_V1);
    assert_eq!(header.rows, 6);
    assert_eq!(rows.len(), 6);
    assert_eq!((header.first_index, header.last_index), (1, 6));
    assert_eq!((header.min_time_ns, header.max_time_ns), (1_000, 1_005));
    // the checksums are checked: a flipped byte in the header, and in a row, is refused
    for at in [20usize, bytes.len() - 5] {
        let mut damaged = bytes.clone();
        damaged[at] ^= 0x40;
        assert!(
            segment::decode(&damaged).is_err(),
            "a flipped byte at {at} was accepted ({name})"
        );
    }
}

// obligation: D7.3-7
#[test]
fn every_segment_and_index_key_begins_with_the_org_and_project() {
    let rig = Rig::new(203);
    let t = Tenant::new();
    let s = slot(22);
    let engine = rig.open(&[22], limits(), 1);
    commands(&engine, &t, s, 0, 4);
    engine.cut_now(&ctx(), s).expect("cut").expect("sealed");
    engine.close().expect("close");
    let prefix = {
        let mut p = t.org.as_bytes().to_vec();
        p.extend_from_slice(t.project.as_bytes());
        p
    };
    let files = segment_files(&rig, "data/g22");
    assert!(!files.is_empty());
    for (path, bytes) in &files {
        // the file's name and the identity at the start of its header
        let name = path.rsplit('/').next().expect("a name");
        assert!(
            name.starts_with(&format!("{}{}", t.org, t.project)),
            "{name} does not begin with the org and the project"
        );
        assert_eq!(
            &bytes[8..8 + 32],
            &prefix[..],
            "the header does not begin with the org and the project"
        );
        // every key of the reader-side index
        let segment = Segment::open(path, bytes).expect("an index");
        assert!(!segment.index.is_empty());
        for entry in &segment.index {
            assert!(
                entry.key.starts_with(&prefix),
                "an index key does not begin with the org and the project"
            );
        }
    }
    // and no key can be built without them
    let key = index_key(&t.org, &t.project, Signal::Metric, b"series", 7);
    assert!(key.starts_with(&prefix));
    let other = Tenant {
        project: id(9),
        ..t
    };
    assert!(
        !index_key(&other.org, &other.project, Signal::Metric, b"series", 7).starts_with(&prefix)
    );
}

// obligation: O110-6
#[test]
fn a_cut_moves_readers_to_a_new_generation_atomically_and_old_readers_keep_their_view() {
    let rig = Rig::new(204);
    let t = Tenant::new();
    let s = slot(23);
    let engine = rig.open(&[23], limits(), 1);
    commands(&engine, &t, s, 0, 5);
    let cursor = sp_model::Cursor {
        group: E::group_of(s),
        index: 5,
    };
    let before = engine
        .read_at_least(&ctx(), &t.scope(), cursor)
        .expect("view");
    // before the cut the rows live in the window and reference WAL frames by locator
    assert_eq!(before.view().window.len(), 5);
    assert!(before.view().segments.segments.is_empty());
    for row in before.view().window.rows() {
        assert_eq!(
            row.locator.index, row.index,
            "a row references the WAL frame of its entry"
        );
    }
    let key = series_key(&t, s, 0);
    let rows_before = before
        .records(t.project, Signal::Metric, &key)
        .expect("rows");
    assert!(!segment_dir_exists(&rig, "data/g23", 2));
    engine.cut_now(&ctx(), s).expect("cut").expect("sealed");
    assert!(
        segment_dir_exists(&rig, "data/g23", 2),
        "the cut published generation 2"
    );
    // a reader that took its view before the cut keeps reading what it read
    assert_eq!(before.view().window.len(), 5);
    assert_eq!(
        before
            .records(t.project, Signal::Metric, &key)
            .expect("rows"),
        rows_before
    );
    // a reader that starts after it reads the sealed segments, with the window above them empty
    let after = engine
        .read_at_least(&ctx(), &t.scope(), cursor)
        .expect("view");
    assert_eq!(after.view().window.len(), 0);
    assert!(!after.view().segments.segments.is_empty());
    assert_eq!(
        after
            .records(t.project, Signal::Metric, &key)
            .expect("rows"),
        rows_before
    );
    engine.close().expect("close");
    let _ = (
        Id::from_bytes([1; 16]),
        Value::Count(0),
        ReceiptRequest {
            project: t.project,
            source: t.source,
            producer: t.producer,
            slot: s,
            batch: batch_id(0),
            original_hash: hash_of(0, 0),
        },
    );
}

fn segment_dir_exists(rig: &Rig, slot_dir: &str, generation: u64) -> bool {
    let dir = Path::new(slot_dir).join(format!("gen-{generation:020}"));
    rig.disk
        .with(|d| !d.list(&dir).unwrap_or_default().is_empty())
}

/// The report of the cut of 10 new commands after `prior` earlier cuts, each of which sealed segments of a day of its
/// own (so every one adds distinct segment files to the sealed history).
fn cut_after_generations(prior: u64) -> sp_storage::cut::CutReport {
    let rig = Rig::new(300 + prior);
    let t = Tenant::new();
    let s = slot(24);
    let engine = rig.open(&[24], limits(), 1);
    let day = 86_400_000_000_000i64;
    let mut no = 0u64;
    for g in 0..=prior {
        for _ in 0..10 {
            let b = one(
                &t,
                s,
                no,
                (no % 8) as usize,
                day * (g as i64 + 1) + no as i64,
                no,
            );
            applied(engine.append(&ctx(), &t.scope(), &b));
            no += 1;
        }
        if g < prior {
            engine.cut_now(&ctx(), s).expect("a cut").expect("sealed");
        }
    }
    let report = engine.cut_now(&ctx(), s).expect("a cut").expect("sealed");
    engine.close().expect("close");
    report
}

// Review finding I5 of Task 1.6, fixed by Task 1.6b: the generation root used to list every sealed file with its digest
// and to be rewritten whole by each cut, so a cut's bytes grew with the sealed history (2,638 bytes after 8
// generations, 26,412 after 160). The probe keeps both arms (a cut of ten commands after 8 and after 160 sealed
// generations, each of which added a segment file of its own) and adds an absolute figure: the bytes of the cut do
// not depend on the history, and they are small.

/// The most bytes a cut of ten one-sample commands may hand to the disk, whatever the history behind it: the segment
/// file, one manifest segment, the root, `CURRENT`, the verified-set record and the metadata transaction that removes
/// the sealed outcomes (the pages `redb` rewrites for that commit are most of it: 18.6 KiB were measured after 8 and
/// after 160 sealed generations).
const TEN_COMMAND_CUT_BYTES: u64 = 24_576;

// obligation: I-fs-20
#[test]
fn the_bytes_of_a_cut_of_ten_new_commands_do_not_grow_with_the_sealed_history_behind_it() {
    let reports: Vec<(u64, sp_storage::cut::CutReport)> = [8u64, 160, 1_000]
        .into_iter()
        .map(|history| (history, cut_after_generations(history)))
        .collect();
    for (history, report) in &reports {
        eprintln!(
            "cut of 10 commands after {history} sealed generations: {} bytes, {} manifest segments, merge {:?} ({} bytes)",
            report.bytes_written,
            report.manifest_segments,
            report.merge_generation,
            report.merge_bytes_written
        );
        assert_eq!(report.frames_read, 10);
        assert_eq!(report.merge_error, None, "{report:?}");
        assert_eq!(report.record_error, None, "{report:?}");
        // one fixed budget for every history, and the budget of a merge
        assert!(
            report.bytes_written <= TEN_COMMAND_CUT_BYTES,
            "a cut of ten commands wrote {} bytes after {history} generations, above the figure of {TEN_COMMAND_CUT_BYTES}",
            report.bytes_written
        );
        assert!(report.merge_bytes_written <= sp_durablefs::MERGE_BUDGET_ENTRIES * 128 + 16 * 1024);
    }
    let first = reports[0].1.bytes_written as f64;
    for (history, report) in &reports[1..] {
        assert!(
            (report.bytes_written as f64) / first < 1.25,
            "the bytes of a cut grew with the sealed history: {first} versus {} after {history}",
            report.bytes_written
        );
    }
}

/// The limits of a test engine that cuts on its own every `every` commands.
fn cutting(every: u64) -> sp_storage::engine::Limits {
    let mut config = limits();
    config.cut_commands = every;
    config
}

// obligation: I-meta-19
#[test]
fn a_rowless_workload_cuts_without_segment_files_and_the_seal_survives_a_restart() {
    let rig = Rig::new(210);
    let t = Tenant::new();
    let s = slot(25);
    let engine = rig.open(&[25], cutting(8), 1);
    // one batch makes the only row; sixty replays of it make none
    let first = one(&t, s, 1, 0, 1_000, 1);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &first));
    for _ in 0..60 {
        assert_eq!(applied(engine.append(&ctx(), &t.scope(), &first)), receipt);
    }
    engine.flush(&ctx()).expect("flush");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !engine.cuts().iter().any(|(_, report)| report.cut >= 50) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let cuts = engine.cuts();
    let rowless: Vec<_> = cuts
        .iter()
        .map(|(_, report)| report)
        .filter(|report| report.cut > 8)
        .collect();
    assert!(
        rowless.len() >= 4,
        "the windows of the replays were sealed: {cuts:?}"
    );
    for report in &rowless {
        assert!(report.files.is_empty(), "{report:?}");
        assert_eq!(report.frames_read, 0, "{report:?}");
        assert_eq!(report.merge_error, None, "{report:?}");
    }
    // the generations are published in order, each above the one before
    assert!(
        cuts.windows(2)
            .all(|w| w[0].1.generation < w[1].1.generation && w[0].1.cut < w[1].1.cut),
        "{cuts:?}"
    );
    engine.close().expect("close");

    // a restart finds the identity and the receipt, and the group takes the next batch
    let engine = rig.open(&[25], cutting(8), 2);
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &first))
            .expect("the receipt"),
        receipt
    );
    let next = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 2, 1, 1_001, 2)));
    assert!(next.cursor.index > receipt.cursor.index);
    engine.close().expect("close");
}

// obligation: I-fs-24
#[test]
fn over_two_hundred_cuts_the_manifest_stays_bounded_and_every_cut_and_merge_is_within_its_figure() {
    let rig = Rig::new(211);
    let t = Tenant::new();
    let s = slot(26);
    let engine = rig.open(&[26], limits(), 1);
    let day = 86_400_000_000_000i64;
    let (mut no, mut most_segments, mut merges, mut most_merge, mut most_cut) =
        (0u64, 0usize, 0u32, 0u64, 0u64);
    for g in 0..200u64 {
        for _ in 0..3 {
            let b = one(
                &t,
                s,
                no,
                (no % 8) as usize,
                day * (g as i64 + 1) + no as i64,
                no,
            );
            applied(engine.append(&ctx(), &t.scope(), &b));
            no += 1;
        }
        let report = engine.cut_now(&ctx(), s).expect("a cut").expect("sealed");
        assert_eq!(report.merge_error, None, "{report:?}");
        most_segments = most_segments.max(report.manifest_segments);
        most_cut = most_cut.max(report.bytes_written);
        if report.merge_generation.is_some() {
            merges += 1;
            most_merge = most_merge.max(report.merge_bytes_written);
        }
    }
    eprintln!(
        "200 cuts of 3 commands: at most {most_segments} manifest segments, {merges} merges (the largest wrote {most_merge} bytes), the largest cut wrote {most_cut} bytes"
    );
    assert!(
        most_segments <= sp_durablefs::MAX_MANIFEST_SEGMENTS,
        "{most_segments}"
    );
    assert!(merges > 40, "{merges} merges");
    assert!(
        most_merge <= sp_durablefs::MERGE_BUDGET_ENTRIES * 128 + 16 * 1024,
        "a merge wrote {most_merge} bytes"
    );
    assert!(
        most_cut <= TEN_COMMAND_CUT_BYTES,
        "a cut wrote {most_cut} bytes"
    );
    engine.close().expect("close");
}

/// The report of a retained-tail cut of `new` commands after `before` prior commands and a first retained-tail cut.
fn second_retained_cut(before: u64, new: u64) -> sp_storage::cut::CutReport {
    use sp_storage::wal::RetainPolicy;

    let rig = Rig::new(250 + before);
    let t = Tenant::new();
    let s = slot(27);
    let mut cfg = limits();
    cfg.segment_bytes = 64 * 1024;
    let engine = rig.open(&[27], cfg, 1);
    commands(&engine, &t, s, 0, before);
    let policy = RetainPolicy {
        slowest_voter_match: Some(before.saturating_sub(50)),
        max_segments: 8,
        max_bytes: 64 << 20,
    };
    let first = engine
        .cut_retained_now(&ctx(), s, policy)
        .expect("first retained cut")
        .expect("something to seal");
    assert_eq!(first.cut, before);
    assert!(first.retained_segments > 0);

    commands(&engine, &t, s, before, new);
    let second = engine
        .cut_retained_now(&ctx(), s, policy)
        .expect("second retained cut")
        .expect("something to seal");
    engine.close().expect("close");
    second
}

// obligation: D7.1-24
#[test]
fn bytes_per_cut_stay_proportional_to_new_commands_with_a_retained_tail() {
    let small = second_retained_cut(100, 10);
    let large = second_retained_cut(4_000, 10);
    eprintln!(
        "bytes of a retained-tail cut of 10 new commands: after 100 commands {} ({} retained), after 4,000 commands {} ({} retained)",
        small.bytes_written, small.retained_segments, large.bytes_written, large.retained_segments,
    );
    let (lo, hi) = (
        small.bytes_written.min(large.bytes_written) as f64,
        small.bytes_written.max(large.bytes_written) as f64,
    );
    assert!(lo > 0.0, "a cut writes something");
    assert!(
        hi / lo < 1.25,
        "the bytes of a retained-tail cut grew with history: {} versus {} (ratio {:.3})",
        small.bytes_written,
        large.bytes_written,
        hi / lo
    );
}
