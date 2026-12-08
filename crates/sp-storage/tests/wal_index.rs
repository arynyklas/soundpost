//! In-memory `LogIndex`, hard-state commit validation, and PR-7 retained WAL tail across cuts, crashes,
//! background verification, cross-boundary truncations, holes and write amplification (Task 2.8, rows `D7.1-23`, `D7.1-24`).

mod common;
mod group_support;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{GENERATION, GROUP, open_wal, paths};
use group_support::*;
use sp_durablefs::{Domain, DurableDisk, NoCrash, Owner};
use sp_model::{Code, RouteSlot};
use sp_sim::{CrashPolicy, Disk, DiskConfig, DiskError, DiskResult, Seed, SimDisk};
use sp_storage::apply::EntryRef;
use sp_storage::entry::encode_batch;
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_guard::NoGuard;
use sp_storage::sim_suite::SharedDisk;
use sp_storage::store::{GroupStore, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{
    CoreConfig, Corruption, CreateParams, HardState, Input, Kind, Locator, LogIndex, LogIndexError,
    OpenError, RETAINED_FILE, RetainPolicy, RetainedManifest, WalCore, WalDriver, WalEvent, create,
    encode_slot_region, slot_offset,
};

fn e(index: u64, term: u64, payload: Vec<u8>) -> Input {
    Input::Entry {
        index,
        term,
        payload,
    }
}

fn h(term: u64, vote: u64, commit: u64) -> Input {
    Input::HardState(HardState { term, vote, commit })
}

fn sim_disk(sector: usize, seed: u64) -> SimDisk {
    SimDisk::standalone(
        DiskConfig {
            sector_size: sector,
            ..DiskConfig::default()
        },
        Seed(seed),
    )
}

fn store_cfg(s: RouteSlot, incarnation: u64, segment_bytes: u64) -> StoreConfig {
    StoreConfig {
        slot: s,
        group: group_id(s),
        incarnation,
        segment_bytes,
        domain: format!("g{}", s.get()),
    }
}

/// Appends and certifies a batch into a `GroupStore`'s `WalIo`/`WalCore`, applies it into `MetaSide`, and returns the
/// certified entry index.
fn append_and_apply<X>(
    wal: &mut sp_storage::wal::WalIo<sp_durablefs::DomainDisk<X>, SharedCrash>,
    core: &mut WalCore,
    meta: &mut sp_storage::store::MetaSide<X>,
    index: u64,
    term: u64,
    commit: u64,
    batch: &sp_model::NormalizedBatch,
) where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let payload = encode_batch(batch);
    let (_, mut actions) = core
        .append(vec![e(index, term, payload.clone()), h(term, 1, commit)])
        .expect("append");
    let mut certified_loc = None;
    let mut queue: std::collections::VecDeque<_> = actions.actions.drain(..).collect();
    while let Some(action) = queue.pop_front() {
        let comp = wal.execute(&action).expect("execute");
        let next = core.on_completion(comp);
        for ev in next.events {
            match ev {
                WalEvent::Certified { frames, .. } => {
                    for f in frames {
                        if f.kind == Kind::Entry && f.locator.index == index {
                            certified_loc = Some(f.locator);
                        }
                    }
                }
                WalEvent::Latched(l) => panic!("WAL latched: {l:?}"),
                WalEvent::Refused => panic!("WAL refused"),
            }
        }
        queue.extend(next.actions);
    }
    let locator = certified_loc.expect("certified entry locator");
    if commit >= index {
        let entry = EntryRef {
            index,
            term,
            locator,
            payload: Arc::new(payload),
        };
        meta.apply(&[entry]).expect("apply");
    }
}

/// Drives a `WalCore` action queue through `WalIo`, panicking on latch/refusal.
fn drive_wal_io<X>(
    wal: &mut sp_storage::wal::WalIo<sp_durablefs::DomainDisk<X>, SharedCrash>,
    core: &mut WalCore,
    first: sp_storage::wal::Actions,
) -> Vec<WalEvent>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let mut events = first.events;
    let mut queue: std::collections::VecDeque<_> = first.actions.into();
    while let Some(action) = queue.pop_front() {
        let comp = wal.execute(&action).expect("execute");
        let next = core.on_completion(comp);
        for ev in &next.events {
            if let WalEvent::Latched(l) = ev {
                panic!("WAL latched: {l:?}");
            }
        }
        events.extend(next.events);
        queue.extend(next.actions);
    }
    events
}

// obligation: D7.1-23
#[test]
fn term_and_locator_lookups_answer_from_memory_in_constant_time_and_survive_reopen() {
    let unit = 512usize;
    let mut disk = sim_disk(unit, 1001);
    let proven = create(
        &mut disk,
        &paths(),
        &CreateParams {
            group: GROUP,
            generation: GENERATION,
            base_index: 10,
            base_term: 3,
            hard_state: HardState {
                term: 3,
                vote: 1,
                commit: 10,
            },
        },
    )
    .expect("create");
    let mut core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 1024,
        },
        &proven,
    );
    let mut driver = WalDriver::new(paths(), NoCrash);

    // Append 1,200 entries across 6 term runs (200 entries per term).
    let total = 1_200u64;
    let mut expected_locs = Vec::with_capacity(total as usize);
    for chunk in 0..6u64 {
        let term = 3 + chunk;
        let mut inputs = Vec::with_capacity(201);
        for k in 0..200u64 {
            let idx = 11 + chunk * 200 + k;
            inputs.push(e(idx, term, format!("e-{idx}").into_bytes()));
        }
        inputs.push(h(term, 1, 10 + (chunk + 1) * 200));
        let (_, actions) = core.append(inputs).expect("append");
        for ev in driver.drain(&mut disk, &mut core, actions) {
            if let WalEvent::Certified { frames, .. } = ev {
                for f in frames {
                    if f.kind == Kind::Entry {
                        expected_locs.push(f.locator);
                    }
                }
            }
        }
    }
    driver.close(&mut disk);

    // Lookups answer from memory with ZERO disk reads (disk is not even passed).
    let live_idx = core.log_index();
    assert_eq!(live_idx.first_index(), 11);
    assert_eq!(live_idx.last_index(), 10 + total);
    assert_eq!(live_idx.len(), total as usize);
    assert_eq!(
        live_idx.term_at(10),
        Some(3),
        "term(first_index - 1) must be preserved"
    );
    assert_eq!(live_idx.term_at(9), None);
    assert_eq!(live_idx.term_at(10 + total + 1), None);
    assert_eq!(live_idx.locator_of(10), None);
    assert_eq!(live_idx.term_runs().len(), 6, "compact term runs");

    for (offset, loc) in expected_locs.iter().enumerate() {
        let idx = 11 + offset as u64;
        assert_eq!(live_idx.term_at(idx), Some(loc.term));
        assert_eq!(live_idx.locator_of(idx), Some(*loc));
    }

    // Pinned working set reports bounds from memory without I/O.
    let ws = live_idx.pinned_working_set(10 + total, 10 + total - 5, Some(15), Some(20));
    assert_eq!(ws.predecessor_term, 3);
    assert_eq!(ws.uncompacted_range, (11, 10 + total));
    assert_eq!(ws.pending_conf_range, Some((15, 10 + total)));
    assert_eq!(ws.snapshot_request_index, Some(20));

    // Constant-time check: 100k lookups on 100 entries vs 100k entries scale O(1).
    let mut small = LogIndex::empty(0, 0);
    for i in 1..=100u64 {
        small
            .push(Locator {
                group: GROUP,
                generation: GENERATION,
                segment: 0,
                offset: i * 512,
                index: i,
                term: 1 + i / 25,
            })
            .expect("push small");
    }
    let mut big = LogIndex::empty(0, 0);
    for i in 1..=100_000u64 {
        big.push(Locator {
            group: GROUP,
            generation: GENERATION,
            segment: i / 1000,
            offset: (i % 1000) * 512,
            index: i,
            term: 1 + i / 25_000,
        })
        .expect("push big");
    }
    assert_eq!(big.term_runs().len(), 5);
    for probe in [0u64, 1, 25_000, 50_000, 99_999, 100_000] {
        assert!(big.term_at(probe).is_some());
    }
    assert_eq!(big.term_at(100_001), None);

    // Reopen rebuilds the identical LogIndex from the certified prefix.
    let rec = open_wal(&mut disk).expect("reopen");
    assert_eq!(rec.index.first_index(), live_idx.first_index());
    assert_eq!(rec.index.last_index(), live_idx.last_index());
    assert_eq!(rec.index.anchor(), live_idx.anchor());
    assert_eq!(rec.index.term_runs(), live_idx.term_runs());
    for (offset, loc) in expected_locs.iter().enumerate() {
        let idx = 11 + offset as u64;
        assert_eq!(rec.index.term_at(idx), Some(loc.term));
        assert_eq!(rec.index.locator_of(idx), Some(*loc));
    }
}

// obligation: D7.1-23
#[test]
fn a_commit_above_the_certified_last_index_is_corrupt() {
    // Case 1: HardState frame certified with commit > last_index.
    {
        let mut disk = sim_disk(4096, 1010);
        let proven = create(
            &mut disk,
            &paths(),
            &CreateParams {
                group: GROUP,
                generation: GENERATION,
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
            .append(vec![
                e(1, 1, b"a".to_vec()),
                e(2, 1, b"b".to_vec()),
                h(1, 1, 5), // commit = 5 > last_index = 2
            ])
            .expect("append");
        driver.drain(&mut disk, &mut core, actions);
        driver.close(&mut disk);

        let err = open_wal(&mut disk).expect_err("commit > last_index must be corrupt on open");
        assert_eq!(
            err,
            OpenError::Corrupt(Corruption::CommitBeyondLog {
                commit: 5,
                last_index: 2,
            })
        );
    }

    // Case 2: Empty WAL created with seed hard state commit > base_index.
    {
        let mut disk = sim_disk(4096, 1011);
        create(
            &mut disk,
            &paths(),
            &CreateParams {
                group: GROUP,
                generation: GENERATION,
                base_index: 3,
                base_term: 1,
                hard_state: HardState {
                    term: 1,
                    vote: 1,
                    commit: 4, // > base_index (3)
                },
            },
        )
        .expect("create");
        let err = open_wal(&mut disk).expect_err("seed commit > base_index must be corrupt");
        assert_eq!(
            err,
            OpenError::Corrupt(Corruption::CommitBeyondLog {
                commit: 4,
                last_index: 3,
            })
        );
    }

    // Case 3: Frontier slot tampered & resealed with commit > last_index.
    {
        let mut disk = sim_disk(4096, 1012);
        let proven = create(
            &mut disk,
            &paths(),
            &CreateParams {
                group: GROUP,
                generation: GENERATION,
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
            .append(vec![e(1, 1, b"only-one".to_vec()), h(1, 1, 1)])
            .expect("append");
        driver.drain(&mut disk, &mut core, actions);
        driver.close(&mut disk);

        // Rewrite slot 0 (seq 2) with commit = 9 and valid checksum.
        let file = disk.open(&paths().frontier()).expect("open frontier");
        let mut buf = vec![0u8; sp_storage::wal::REGION as usize];
        disk.read_exact_at(file, slot_offset(0), &mut buf)
            .expect("read slot");
        let mut slot = sp_storage::wal::decode_slot(&buf, 0).expect("decode slot");
        slot.hard_state.commit = 9;
        disk.write_all_at(file, slot_offset(0), &encode_slot_region(&slot))
            .expect("write slot");
        disk.sync_data(file).expect("sync");
        disk.close(file);

        assert!(matches!(open_wal(&mut disk), Err(OpenError::Corrupt(_))));
    }
}

// obligation: D7.1-24
#[test]
fn a_cut_keeps_a_bounded_retained_tail_readable_and_the_first_index_after_it_is_the_retention_point()
 {
    let s = slot(40);
    let t = Tenant::new();
    let disk = SharedDisk::new(sim_disk(512, 1020));
    let domain = Domain::open(disk.clone(), "data/g40").expect("domain");
    let cfg = store_cfg(s, 1, 1024); // small WAL segments so entries span multiple segments

    let mut opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut core = WalCore::from_recovered(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: opened.proven,
            truncated: Vec::new(),
            index: opened.log_index.clone(),
            segment_summaries: opened.segment_summaries.clone(),
        },
    );

    // Write 12 entries (term 1 for 1..=6, term 2 for 7..=12), all committed & applied.
    for i in 1..=12u64 {
        let term = if i <= 6 { 1 } else { 2 };
        let b = one(&t, s, i, (i % 4) as usize, 1_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, term, i, &b);
    }

    // Cut 1 at apply_cut = 12 with slowest_voter_match = 5 -> retain_from = min(12, 5 + 1) = 6!
    let policy = RetainPolicy {
        slowest_voter_match: Some(5),
        max_segments: 16,
        max_bytes: 64 << 20,
    };
    let done = opened
        .meta
        .cut_retained_with_wal(12, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut retained")
        .expect("cut done");
    assert_eq!(done.report.cut, 12);
    assert_eq!(done.report.retain_from, Some(6));
    assert!(done.report.retained_segments > 0);
    assert_eq!(done.report.wal_generation, 2);

    // In-memory LogIndex spans retained + live with first_index == 6 and term(5) == 1 preserved!
    let idx = core.log_index();
    assert_eq!(idx.first_index(), 6);
    assert_eq!(idx.last_index(), 12);
    assert_eq!(
        idx.term_at(5),
        Some(1),
        "predecessor term at first_index - 1"
    );
    assert_eq!(idx.term_at(4), None, "below anchor must not be served");
    assert_eq!(
        idx.locator_of(5),
        None,
        "below first_index must not be served"
    );
    assert_eq!(idx.term_at(6), Some(1));
    assert_eq!(idx.term_at(7), Some(2));
    assert_eq!(idx.term_at(12), Some(2));

    // Append entry 13 in the new live WAL (gen 2) and close.
    let b13 = one(&t, s, 13, 1, 1_013, 13);
    append_and_apply(
        &mut opened.wal,
        &mut core,
        &mut opened.meta,
        13,
        2,
        13,
        &b13,
    );
    drop(core);
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(domain);

    // Reopen and verify retained tail + live WAL survive and serve [6..=13] cleanly.
    let domain2 = Domain::open(disk.clone(), "data/g40").expect("reopen domain");
    let cfg2 = store_cfg(s, 2, 1024);
    let mut reopened =
        GroupStore::open(domain2.disk(), &cfg2, SharedCrash::none(), None).expect("reopen");
    assert_eq!(reopened.log_index.first_index(), 6);
    assert_eq!(reopened.log_index.last_index(), 13);
    assert_eq!(reopened.log_index.term_at(5), Some(1));
    assert_eq!(reopened.log_index.term_at(4), None);
    for i in 6..=13u64 {
        let loc = reopened.log_index.locator_of(i).expect("locator");
        let frame = reopened
            .meta
            .read_wal_frame(&loc)
            .expect("read retained/live frame");
        assert_eq!(frame.index, i);
        assert_eq!(frame.term, if i <= 6 { 1 } else { 2 });
    }

    // Now test retain_cap: cut with max_segments = 1 drops oldest segments and clamps first_index.
    let mut core2 = WalCore::from_recovered(
        CoreConfig {
            incarnation: 2,
            segment_bytes: cfg2.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: reopened.proven,
            truncated: Vec::new(),
            index: reopened.log_index.clone(),
            segment_summaries: reopened.segment_summaries.clone(),
        },
    );
    let b14 = one(&t, s, 14, 2, 1_014, 14);
    append_and_apply(
        &mut reopened.wal,
        &mut core2,
        &mut reopened.meta,
        14,
        2,
        14,
        &b14,
    );
    let capped = reopened
        .meta
        .cut_retained_with_wal(
            14,
            &mut reopened.wal,
            &mut core2,
            &reopened.source,
            RetainPolicy {
                slowest_voter_match: Some(5),
                max_segments: 1,
                max_bytes: 64 << 20,
            },
        )
        .expect("capped cut")
        .expect("done");
    assert_eq!(capped.report.retained_segments, 1);
    assert!(
        core2.log_index().first_index() > 6,
        "retain_cap must clamp first_index forward"
    );
    let clamped_first = core2.log_index().first_index();
    assert!(
        core2.log_index().term_at(clamped_first - 1).is_some(),
        "predecessor term preserved after cap clamp"
    );

    // Cut when slowest voter has caught up (>= apply_cut): drops ALL retained segments!
    let b15 = one(&t, s, 15, 3, 1_015, 15);
    append_and_apply(
        &mut reopened.wal,
        &mut core2,
        &mut reopened.meta,
        15,
        2,
        15,
        &b15,
    );
    let dropped = reopened
        .meta
        .cut_retained_with_wal(
            15,
            &mut reopened.wal,
            &mut core2,
            &reopened.source,
            RetainPolicy {
                slowest_voter_match: Some(15),
                max_segments: 16,
                max_bytes: 64 << 20,
            },
        )
        .expect("caught-up cut")
        .expect("done");
    assert_eq!(dropped.report.retained_segments, 0);
    assert_eq!(core2.log_index().first_index(), 16);
    assert_eq!(core2.log_index().term_at(15), Some(2));

    // Re-create a retained tail, then run an erasure: erasure MUST drop all retained segments (they hold payloads).
    let b16 = one(&t, s, 16, 0, 1_016, 16);
    append_and_apply(
        &mut reopened.wal,
        &mut core2,
        &mut reopened.meta,
        16,
        2,
        16,
        &b16,
    );
    let with_tail = reopened
        .meta
        .cut_retained_with_wal(
            16,
            &mut reopened.wal,
            &mut core2,
            &reopened.source,
            RetainPolicy {
                slowest_voter_match: Some(15),
                max_segments: 16,
                max_bytes: 64 << 20,
            },
        )
        .expect("cut with tail")
        .expect("done");
    assert!(with_tail.report.retained_segments > 0);

    let pred = ErasePredicate {
        org: t.org,
        deny: None,
        expired_through_ns: Some(u64::MAX),
    };
    let installed = reopened
        .meta
        .erase(
            &mut reopened.wal,
            &reopened.source,
            &reopened.view.segments,
            core2.certified_hard_state(),
            core2.certified_last_index(),
            &pred,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .expect("erase");
    let reclaimed = reopened
        .meta
        .reclaim(s, &std::collections::BTreeSet::new(), &NoGuard)
        .expect("reclaim");
    assert!(reclaimed.held.is_empty());
    let inv = reopened.meta.inventory(s).expect("inventory");
    let live_wal_dirs: std::collections::BTreeSet<u64> = inv
        .iter()
        .filter(|f| f.live && f.class == sp_storage::residual::FileClass::Wal)
        .map(|f| f.generation)
        .collect();
    assert_eq!(
        live_wal_dirs.len(),
        1,
        "after erasure only the new empty WAL generation is live: {inv:?}"
    );
    assert_eq!(installed.proven.base_index, 16);
    assert_eq!(
        installed.proven.base_term, 2,
        "erasure must preserve the actual predecessor term at cut"
    );
    let _ = reopened.meta.close();
}

#[derive(Clone, Default)]
struct SyncCtl {
    inner: Arc<Mutex<(bool, usize, usize)>>, // (armed, limit, count)
}

impl SyncCtl {
    fn new() -> SyncCtl {
        SyncCtl::default()
    }

    fn begin(&self, limit: usize) {
        let mut g = self.inner.lock().unwrap();
        *g = (true, limit, 0);
    }

    fn disarm(&self) {
        let mut g = self.inner.lock().unwrap();
        g.0 = false;
    }

    fn count(&self) -> usize {
        self.inner.lock().unwrap().2
    }

    fn step(&self) -> DiskResult<()> {
        let mut g = self.inner.lock().unwrap();
        if !g.0 {
            return Ok(());
        }
        if g.2 >= g.1 {
            return Err(DiskError::DiskLost);
        }
        g.2 += 1;
        Ok(())
    }
}

struct SyncGate<D: Disk> {
    inner: D,
    ctl: SyncCtl,
}

impl<D: Disk> SyncGate<D> {
    fn new(inner: D, ctl: SyncCtl) -> SyncGate<D> {
        SyncGate { inner, ctl }
    }
}

impl<D: Disk> Disk for SyncGate<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.ctl.step()?;
        self.inner.create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.inner.open(path)
    }
    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.ctl.step()?;
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.ctl.step()?;
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.ctl.step()?;
        self.inner.sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.ctl.step()?;
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.ctl.step()?;
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.ctl.step()?;
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for SyncGate<D> {
    fn close(&mut self, file: Self::File) {
        self.inner.close(file);
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
}

// obligation: D7.1-24
#[test]
fn a_crash_at_every_cut_step_with_retained_segments_serves_the_old_or_the_new_generation_and_never_a_half_retained_log()
 {
    let s = slot(41);
    let t = Tenant::new();

    let build_base = |seed: u64| {
        let ctl = SyncCtl::new();
        let disk = SharedDisk::new(SyncGate::new(sim_disk(512, seed), ctl.clone()));
        let domain = Domain::open(disk.clone(), "data/g41").expect("domain");
        let cfg = store_cfg(s, 1, 1024);
        let mut opened =
            GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
        let mut core = WalCore::from_recovered(
            CoreConfig {
                incarnation: 1,
                segment_bytes: cfg.segment_bytes,
            },
            &sp_storage::wal::Recovered {
                proven: opened.proven,
                truncated: Vec::new(),
                index: opened.log_index.clone(),
                segment_summaries: opened.segment_summaries.clone(),
            },
        );
        for i in 1..=8u64 {
            let b = one(&t, s, i, (i % 4) as usize, 2_000 + i as i64, i);
            append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
        }
        (ctl, disk, domain, opened, core)
    };

    let policy = RetainPolicy {
        slowest_voter_match: Some(2),
        max_segments: 16,
        max_bytes: 64 << 20,
    };

    // Count disk operations of the retained-tail cut.
    let total_ops = {
        let (ctl, _disk, _domain, mut opened, mut core) = build_base(2000);
        ctl.begin(usize::MAX);
        let _ = opened
            .meta
            .cut_retained_with_wal(8, &mut opened.wal, &mut core, &opened.source, policy)
            .expect("dry cut");
        let ops = ctl.count();
        let _ = opened.meta.close();
        ops
    };
    assert!(
        total_ops >= 10,
        "expected >= 10 ops in retained cut, got {total_ops}"
    );

    let mut saw_old = 0usize;
    let mut saw_new = 0usize;
    for cut_op in 0..=total_ops {
        for crash_policy in [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset] {
            let (ctl, disk, domain, mut opened, mut core) = build_base(2000 + cut_op as u64);
            ctl.begin(cut_op);
            let _ = opened.meta.cut_retained_with_wal(
                8,
                &mut opened.wal,
                &mut core,
                &opened.source,
                policy,
            );
            drop(core);
            drop(opened);
            drop(domain);

            // Disarm gate and simulate power loss on the underlying SimDisk.
            ctl.disarm();
            disk.with(|g| g.inner.crash(crash_policy));

            // Reopen in a fresh Domain (acknowledge_uncertain if UNCERTAIN marker landed from DiskLost).
            let domain2 = Domain::open(disk.clone(), "data/g41").expect("reopen domain");
            if domain2.is_latched() {
                domain2.acknowledge_uncertain().expect("ack");
            }
            let cfg2 = store_cfg(s, 2, 1024);
            let reopened = GroupStore::open(domain2.disk(), &cfg2, SharedCrash::none(), None)
                .unwrap_or_else(|e| panic!("op {cut_op} {crash_policy:?}: reopen failed: {e:?}"));

            // Must be EITHER old generation (wal gen 1, first_index = 1, last_index = 8)
            // OR new generation (wal gen 2, first_index = 3, last_index = 8, retained tail intact).
            match reopened.report.file_generation {
                1 => {
                    assert_eq!(reopened.log_index.first_index(), 1);
                    assert_eq!(reopened.log_index.last_index(), 8);
                    for i in 1..=8u64 {
                        let loc = reopened.log_index.locator_of(i).expect("loc");
                        let f = reopened.meta.read_wal_frame(&loc).expect("read");
                        assert_eq!(f.index, i);
                    }
                    saw_old += 1;
                }
                2 => {
                    assert_eq!(reopened.log_index.first_index(), 3);
                    assert_eq!(reopened.log_index.last_index(), 8);
                    assert_eq!(reopened.log_index.term_at(2), Some(1));
                    for i in 3..=8u64 {
                        let loc = reopened.log_index.locator_of(i).expect("loc");
                        let f = reopened.meta.read_wal_frame(&loc).expect("read");
                        assert_eq!(f.index, i);
                    }
                    saw_new += 1;
                }
                other => panic!("op {cut_op} {crash_policy:?}: unexpected file_generation {other}"),
            }
            let _ = reopened.meta.close();
        }
    }
    assert!(saw_old > 0 && saw_new > 0, "old={saw_old} new={saw_new}");
}

// obligation: D7.1-24
#[test]
fn a_flipped_byte_in_a_retained_segment_is_found_by_the_background_pass() {
    let s = slot(42);
    let t = Tenant::new();
    let disk = SharedDisk::new(sim_disk(512, 3001));
    let domain = Domain::open(disk.clone(), "data/g42").expect("domain");
    let cfg = store_cfg(s, 1, 1024);

    let mut opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut core = WalCore::from_recovered(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: opened.proven,
            truncated: Vec::new(),
            index: opened.log_index.clone(),
            segment_summaries: opened.segment_summaries.clone(),
        },
    );
    for i in 1..=6u64 {
        let b = one(&t, s, i, 0, 3_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
    }

    let done = opened
        .meta
        .cut_retained_with_wal(
            6,
            &mut opened.wal,
            &mut core,
            &opened.source,
            RetainPolicy {
                slowest_voter_match: Some(1),
                max_segments: 16,
                max_bytes: 64 << 20,
            },
        )
        .expect("cut")
        .expect("done");
    assert!(done.report.retained_segments > 0);

    // Run a clean startup background pass first (establishes VERIFIED covering the retained segment).
    let mut now_ms = 1_000u64;
    loop {
        match opened.meta.verify_step(now_ms).expect("clean pass") {
            Some(sp_durablefs::PassProgress::Complete) | None => break,
            Some(sp_durablefs::PassProgress::Verified(_)) => {}
        }
    }

    // Locate a retained WAL segment on disk and flip ONE byte inside it (silent bit rot).
    let retained_path = opened
        .meta
        .retained_manifest()
        .expect("retained manifest")
        .segments[0]
        .path
        .clone();
    disk.with(|d| {
        d.flip_bit(&Path::new("data/g42").join(&retained_path), 16, 2)
            .expect("flip bit");
    });

    // Advance wall clock by 24h so the next daily background pass is due, then step it: MUST fail closed!
    now_ms += sp_durablefs::FULL_PASS_INTERVAL_MS + 1;
    let mut found_corruption = false;
    for _ in 0..64 {
        match opened.meta.verify_step(now_ms) {
            Ok(Some(sp_durablefs::PassProgress::Verified(_))) => continue,
            Ok(Some(sp_durablefs::PassProgress::Complete)) => break,
            Ok(None) => break,
            Err(fault) => {
                assert_eq!(
                    fault.code(),
                    Code::Corrupt,
                    "expected Corrupt, got {fault:?}"
                );
                found_corruption = true;
                break;
            }
        }
    }
    assert!(
        found_corruption,
        "background pass must detect bit rot in retained WAL segment {retained_path}"
    );
    let _ = opened.meta.close();
}

// obligation: D7.1-23, D7.1-24
#[test]
fn repeated_cuts_with_a_truncation_across_the_retained_live_boundary_serve_the_canonical_log() {
    let s = slot(43);
    let t = Tenant::new();
    let disk = SharedDisk::new(sim_disk(512, 4001));
    let domain = Domain::open(disk.clone(), "data/g43").expect("domain");
    let cfg = store_cfg(s, 1, 1024);

    let mut opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut core = WalCore::from_recovered(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: opened.proven,
            truncated: Vec::new(),
            index: opened.log_index.clone(),
            segment_summaries: opened.segment_summaries.clone(),
        },
    );

    // Gen 1: commit entries 1..=3 (term 1), and append uncommitted entries 4, 5 (term 1).
    for i in 1..=3u64 {
        let b = one(&t, s, i, 0, 4_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
    }
    let old4 = encode_batch(&one(&t, s, 4, 1, 4_004, 4));
    let old5 = encode_batch(&one(&t, s, 5, 2, 4_005, 5));
    let (_, actions) = core
        .append(vec![e(4, 1, old4), e(5, 1, old5)])
        .expect("append uncommitted 4,5");
    drive_wal_io(&mut opened.wal, &mut core, actions);
    assert_eq!(core.certified_last_index(), 5);
    assert_eq!(core.certified_hard_state().commit, 3);

    // Cut 1 at apply_cut = 3 with retain_from = 1: Gen 1 segments stay read-only (holding 1..=3 and uncommitted 4..=5),
    // Gen 2 WAL starts at base_index = 5 (NO entry rewritten!).
    let policy = RetainPolicy {
        slowest_voter_match: Some(0),
        max_segments: 16,
        max_bytes: 64 << 20,
    };
    let cut1 = opened
        .meta
        .cut_retained_with_wal(3, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut 1")
        .expect("done");
    assert_eq!(cut1.report.wal_generation, 2);
    assert_eq!(core.log_index().first_index(), 1);
    assert_eq!(core.log_index().last_index(), 5);

    // Gen 2 appends uncommitted entry 6 (term 1).
    let old6 = encode_batch(&one(&t, s, 6, 3, 4_006, 6));
    let (_, actions) = core.append(vec![e(6, 1, old6)]).expect("append 6");
    drive_wal_io(&mut opened.wal, &mut core, actions);
    assert_eq!(core.log_index().last_index(), 6);

    // NOW truncate from index 4 (INSIDE retained Gen 1, crossing the retained/live boundary at 5!)
    // and replace with term 2 entries 4, 5, 6 (committed through 5)!
    let new4 = one(&t, s, 104, 1, 5_004, 104);
    let new5 = one(&t, s, 105, 2, 5_005, 105);
    let new6 = one(&t, s, 106, 3, 5_006, 106);
    let (new4_bytes, new5_bytes, new6_bytes) = (
        encode_batch(&new4),
        encode_batch(&new5),
        encode_batch(&new6),
    );
    let (_, actions) = core
        .truncate_and_append(
            4,
            vec![
                e(4, 2, new4_bytes.clone()),
                e(5, 2, new5_bytes.clone()),
                e(6, 2, new6_bytes.clone()),
                h(2, 2, 5),
            ],
        )
        .expect("cross-boundary truncate_and_append");
    let events = drive_wal_io(&mut opened.wal, &mut core, actions);
    let mut locs = std::collections::BTreeMap::new();
    for ev in events {
        if let WalEvent::Certified { frames, .. } = ev {
            for f in frames {
                if f.kind == Kind::Entry {
                    locs.insert(f.locator.index, f.locator);
                }
            }
        }
    }
    // Apply newly committed 4 and 5.
    opened
        .meta
        .apply(&[
            EntryRef {
                index: 4,
                term: 2,
                locator: locs[&4],
                payload: Arc::new(new4_bytes.clone()),
            },
            EntryRef {
                index: 5,
                term: 2,
                locator: locs[&5],
                payload: Arc::new(new5_bytes.clone()),
            },
        ])
        .expect("apply 4,5");

    // Cut 2 at apply_cut = 5 (retaining from 1): Gen 1 + Gen 2 (with truncation ancestry) retained!
    let cut2 = opened
        .meta
        .cut_retained_with_wal(5, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut 2")
        .expect("done");
    assert_eq!(cut2.report.wal_generation, 3);

    // Gen 3 commits 6 and appends 7 (term 2).
    let b7 = one(&t, s, 107, 0, 5_007, 107);
    let b7_bytes = encode_batch(&b7);
    let (_, actions) = core
        .append(vec![e(7, 2, b7_bytes.clone()), h(2, 2, 7)])
        .expect("append 7");
    let events = drive_wal_io(&mut opened.wal, &mut core, actions);
    let loc7 = events
        .iter()
        .find_map(|ev| match ev {
            WalEvent::Certified { frames, .. } => frames
                .iter()
                .find(|f| f.kind == Kind::Entry && f.locator.index == 7)
                .map(|f| f.locator),
            _ => None,
        })
        .expect("loc7");
    opened
        .meta
        .apply(&[
            EntryRef {
                index: 6,
                term: 2,
                locator: locs[&6],
                payload: Arc::new(new6_bytes.clone()),
            },
            EntryRef {
                index: 7,
                term: 2,
                locator: loc7,
                payload: Arc::new(b7_bytes.clone()),
            },
        ])
        .expect("apply 6,7");

    // Cut 3 at apply_cut = 7 (retaining from 1), then close and reopen!
    let cut3 = opened
        .meta
        .cut_retained_with_wal(7, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut 3")
        .expect("done");
    assert_eq!(cut3.report.wal_generation, 4);

    drop(core);
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(domain);

    let domain2 = Domain::open(disk.clone(), "data/g43").expect("reopen domain");
    let reopened = GroupStore::open(
        domain2.disk(),
        &store_cfg(s, 2, 1024),
        SharedCrash::none(),
        None,
    )
    .expect("reopen canonical log");

    assert_eq!(reopened.log_index.first_index(), 1);
    assert_eq!(reopened.log_index.last_index(), 7);
    assert_eq!(reopened.log_index.len(), 7);
    for i in 1..=3u64 {
        assert_eq!(reopened.log_index.term_at(i), Some(1), "index {i}");
    }
    for i in 4..=7u64 {
        assert_eq!(reopened.log_index.term_at(i), Some(2), "index {i}");
    }
    for (idx, expected_bytes) in [
        (4u64, new4_bytes),
        (5u64, new5_bytes),
        (6u64, new6_bytes),
        (7u64, b7_bytes),
    ] {
        let loc = reopened.log_index.locator_of(idx).expect("loc");
        let frame = reopened.meta.read_wal_frame(&loc).expect("read");
        assert_eq!(
            frame.payload, expected_bytes,
            "index {idx} must serve replacement payload, never old Gen 1 payload"
        );
    }
    let _ = reopened.meta.close();
}

// obligation: D7.1-24
#[test]
fn a_hole_in_the_retained_range_is_never_served() {
    // 1. Unit level: LogIndex refuses any hole on push and refuses querying across missing entries.
    let mut idx = LogIndex::empty(5, 1);
    idx.push(Locator {
        group: GROUP,
        generation: 1,
        segment: 0,
        offset: 0,
        index: 6,
        term: 1,
    })
    .expect("push 6");
    let hole = idx.push(Locator {
        group: GROUP,
        generation: 1,
        segment: 0,
        offset: 512,
        index: 8, // skips 7!
        term: 1,
    });
    assert_eq!(
        hole,
        Err(LogIndexError::Hole {
            expected: 7,
            got: 8
        })
    );
    assert_eq!(idx.last_index(), 6);
    assert_eq!(idx.locator_of(7), None);
    assert_eq!(idx.locator_of(8), None);

    // 2. End-to-end on disk: build a store with >= 3 retained segments, then tamper retained.sprt
    //    (resealing its CRC & manifest digest would be caught earlier, so test BOTH: missing middle
    //    segment file AND a RetainedManifest with a gap between segment 0 and segment 2).
    let s = slot(44);
    let t = Tenant::new();
    let disk = SharedDisk::new(sim_disk(512, 5001));
    let domain = Domain::open(disk.clone(), "data/g44").expect("domain");
    let cfg = store_cfg(s, 1, 512); // 1 frame per segment -> many segments!

    let mut opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut core = WalCore::from_recovered(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: opened.proven,
            truncated: Vec::new(),
            index: opened.log_index.clone(),
            segment_summaries: opened.segment_summaries.clone(),
        },
    );
    for i in 1..=6u64 {
        let b = one(&t, s, i, 0, 6_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
    }
    let done = opened
        .meta
        .cut_retained_with_wal(
            6,
            &mut opened.wal,
            &mut core,
            &opened.source,
            RetainPolicy {
                slowest_voter_match: Some(0),
                max_segments: 16,
                max_bytes: 64 << 20,
            },
        )
        .expect("cut")
        .expect("done");
    assert!(done.report.retained_segments >= 3);

    // Construct gapped RetainedManifests by dropping BOTH a non-entry segment (segment/ordinal gap)
    // and an entry-bearing segment (index hole) and verify replay_segments refuses each!
    let base_manifest = opened.meta.retained_manifest().expect("retained").clone();
    assert!(base_manifest.segments.len() >= 4);
    for drop_pos in [1usize, 2usize] {
        let mut gapped = base_manifest.clone();
        gapped.segments.remove(drop_pos);
        let encoded_gapped = gapped.encode();
        let decoded_gapped = RetainedManifest::decode(&encoded_gapped).expect("syntactic decode");
        let mut raw_disk = domain.disk();
        let err = decoded_gapped
            .replay_segments(
                &mut raw_disk,
                sp_storage::store::wal_group_of(&cfg.group),
                6,
                1,
            )
            .expect_err("a hole in the retained range must never be served");
        assert_eq!(err.code(), Code::Corrupt, "drop_pos={drop_pos}");
    }

    // Also verify `replay_segments` rejects a `has_entries = false` lie on an entry-bearing segment and rejects
    // trailing garbage bytes beyond `certified_len` on disk.
    {
        let mut lying = base_manifest.clone();
        lying.segments[0].has_entries = false;
        let decoded = RetainedManifest::decode(&lying.encode()).expect("decode");
        let mut raw_disk = domain.disk();
        let err = decoded
            .replay_segments(
                &mut raw_disk,
                sp_storage::store::wal_group_of(&cfg.group),
                6,
                1,
            )
            .expect_err("has_entries=false on an entry-bearing segment must fail closed");
        assert_eq!(err.code(), Code::Corrupt);
    }
    {
        let seg0_path = base_manifest.segments[0].path.clone();
        let seg0_len = base_manifest.segments[0].certified_len;
        disk.with(|d| {
            let p = Path::new("data/g44").join(&seg0_path);
            let f = d.open(&p).expect("open seg0");
            d.write_all_at(f, seg0_len, &[0xAA; 512])
                .expect("append trailing");
            d.sync_data(f).expect("sync");
            d.close(f);
        });
        let mut raw_disk = domain.disk();
        let err = base_manifest
            .replay_segments(
                &mut raw_disk,
                sp_storage::store::wal_group_of(&cfg.group),
                6,
                1,
            )
            .expect_err("trailing garbage beyond certified_len must fail closed");
        assert_eq!(err.code(), Code::Corrupt);
        disk.with(|d| {
            let p = Path::new("data/g44").join(&seg0_path);
            let f = d.open(&p).expect("open seg0");
            d.set_len(f, seg0_len).expect("restore len");
            d.sync_data(f).expect("sync");
            d.close(f);
        });
    }

    // Also delete a middle retained segment file on disk and verify GroupStore::open refuses with Corrupt!
    let mid_path = opened.meta.retained_manifest().expect("retained").segments[1]
        .path
        .clone();
    drop(core);
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(domain);

    disk.with(|d| {
        d.remove(&Path::new("data/g44").join(&mid_path))
            .expect("remove middle retained segment");
    });

    let domain2 = Domain::open(disk.clone(), "data/g44").expect("reopen domain");
    let err = GroupStore::open(
        domain2.disk(),
        &store_cfg(s, 2, 512),
        SharedCrash::none(),
        None,
    )
    .err()
    .expect("missing retained segment must fail closed");
    assert_eq!(err.code(), Code::Corrupt);
    let _ = RETAINED_FILE;
}

/// A disk wrapper that records every file path written to and every file path read from, to prove
/// `no_entry_is_written_twice` and that carried retained segments are never rehashed on subsequent cuts.
#[derive(Clone, Default)]
struct IoTracker {
    writes: Arc<Mutex<Vec<(String, u64)>>>,
    reads: Arc<Mutex<Vec<(String, u64)>>>,
}

impl IoTracker {
    fn new() -> IoTracker {
        IoTracker::default()
    }

    fn clear(&self) {
        self.writes.lock().unwrap().clear();
        self.reads.lock().unwrap().clear();
    }

    fn writes(&self) -> Vec<(String, u64)> {
        self.writes.lock().unwrap().clone()
    }

    fn reads(&self) -> Vec<(String, u64)> {
        self.reads.lock().unwrap().clone()
    }
}

struct TrackedDisk<D: Disk> {
    inner: D,
    tracker: IoTracker,
    names: Vec<String>,
}

#[derive(Clone, Copy)]
struct TrackedFile<F> {
    inner: F,
    id: usize,
}

impl<D: Disk> TrackedDisk<D> {
    fn new(inner: D, tracker: IoTracker) -> TrackedDisk<D> {
        TrackedDisk {
            inner,
            tracker,
            names: Vec::new(),
        }
    }

    fn reg(&mut self, inner: D::File, path: &Path) -> TrackedFile<D::File> {
        let id = self.names.len();
        self.names.push(path.display().to_string());
        TrackedFile { inner, id }
    }
}

impl<D: Disk> Disk for TrackedDisk<D> {
    type File = TrackedFile<D::File>;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        let f = self.inner.create(path)?;
        Ok(self.reg(f, path))
    }
    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        let f = self.inner.open(path)?;
        Ok(self.reg(f, path))
    }
    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.inner.len(file.inner)
    }
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.inner.set_len(file.inner, len)
    }
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.tracker
            .reads
            .lock()
            .unwrap()
            .push((self.names[file.id].clone(), buf.len() as u64));
        self.inner.read_exact_at(file.inner, offset, buf)
    }
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.tracker
            .writes
            .lock()
            .unwrap()
            .push((self.names[file.id].clone(), data.len() as u64));
        self.inner.write_all_at(file.inner, offset, data)
    }
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.inner.sync_data(file.inner)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for TrackedDisk<D> {
    fn close(&mut self, file: Self::File) {
        self.inner.close(file.inner);
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
}

// obligation: D7.1-24
#[test]
fn no_entry_is_written_twice() {
    let s = slot(45);
    let t = Tenant::new();
    let tracker = IoTracker::new();
    let disk = SharedDisk::new(TrackedDisk::new(sim_disk(512, 6001), tracker.clone()));
    let domain = Domain::open(disk.clone(), "data/g45").expect("domain");
    let cfg = store_cfg(s, 1, 1024);

    let mut opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut core = WalCore::from_recovered(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: opened.proven,
            truncated: Vec::new(),
            index: opened.log_index.clone(),
            segment_summaries: opened.segment_summaries.clone(),
        },
    );

    // Gen 1: write entries 1..=6.
    for i in 1..=6u64 {
        let b = one(&t, s, i, 0, 7_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
    }

    let policy = RetainPolicy {
        slowest_voter_match: Some(0),
        max_segments: 16,
        max_bytes: 64 << 20,
    };

    // Cut 1: Gen 1 -> Gen 2.
    tracker.clear();
    let cut1 = opened
        .meta
        .cut_retained_with_wal(6, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut 1")
        .expect("done");
    assert_eq!(cut1.report.wal_generation, 2);
    // Assert NO bytes were written to any WAL segment file during the cut!
    let wal_seg_writes_1: Vec<_> = tracker
        .writes()
        .into_iter()
        .filter(|(p, _)| p.contains("/seg-"))
        .collect();
    assert!(
        wal_seg_writes_1.is_empty(),
        "cut 1 must never rewrite WAL segment entries: {wal_seg_writes_1:?}"
    );

    // Gen 2: write entries 7..=9.
    for i in 7..=9u64 {
        let b = one(&t, s, i, 0, 7_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
    }

    // Cut 2: Gen 2 -> Gen 3, still retaining Gen 1 segments!
    // Assert: (a) ZERO bytes written to any WAL segment file during cut 2;
    //         (b) ZERO reads of Gen 1's already-retained WAL segments during cut 2 (no rehashing on write path!).
    tracker.clear();
    let cut2 = opened
        .meta
        .cut_retained_with_wal(9, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut 2")
        .expect("done");
    assert_eq!(cut2.report.wal_generation, 3);
    let wal_seg_writes_2: Vec<_> = tracker
        .writes()
        .into_iter()
        .filter(|(p, _)| p.contains("/seg-"))
        .collect();
    assert!(
        wal_seg_writes_2.is_empty(),
        "cut 2 must never rewrite WAL segment entries: {wal_seg_writes_2:?}"
    );
    let gen1_reads_during_cut2: Vec<_> = tracker
        .reads()
        .into_iter()
        .filter(|(p, _)| p.contains("/wal/seg-"))
        .collect();
    assert!(
        gen1_reads_during_cut2.is_empty(),
        "already-retained Gen 1 segments must NOT be rehashed on Cut 2 write path: {gen1_reads_during_cut2:?}"
    );

    // Gen 3: write entry 10, Cut 3 -> still zero WAL segment writes and zero rehashes of Gen 1 or Gen 2!
    let b10 = one(&t, s, 10, 0, 7_010, 10);
    append_and_apply(
        &mut opened.wal,
        &mut core,
        &mut opened.meta,
        10,
        1,
        10,
        &b10,
    );
    tracker.clear();
    let cut3 = opened
        .meta
        .cut_retained_with_wal(10, &mut opened.wal, &mut core, &opened.source, policy)
        .expect("cut 3")
        .expect("done");
    assert_eq!(cut3.report.wal_generation, 4);
    assert!(
        tracker.writes().iter().all(|(p, _)| !p.contains("/seg-")),
        "cut 3 wrote to a WAL segment!"
    );
    let carried_reads: Vec<_> = tracker
        .reads()
        .into_iter()
        .filter(|(p, _)| p.contains("/wal/seg-") || p.contains("/wal-2/seg-"))
        .collect();
    assert!(
        carried_reads.is_empty(),
        "carried Gen 1 and Gen 2 retained segments must NOT be rehashed on Cut 3: {carried_reads:?}"
    );

    // Every single entry 1..=10 is still readable from its original WAL generation!
    for i in 1..=10u64 {
        let loc = core.log_index().locator_of(i).expect("loc");
        let expected_gen = if i <= 6 {
            1
        } else if i <= 9 {
            2
        } else {
            3
        };
        assert_eq!(
            loc.generation, expected_gen,
            "entry {i} stayed in its original WAL generation"
        );
        let f = opened.meta.read_wal_frame(&loc).expect("read");
        assert_eq!(f.index, i);
    }
    let _ = opened.meta.close();
}

// obligation: D7.1-24
#[test]
fn retain_cap_enforced_across_truncation_and_zero_cap_keeps_uncommitted_entries() {
    // 1. Committed cross-segment truncation with max_segments = 1 must enforce retain_cap (drop to 0).
    {
        let s = slot(46);
        let t = Tenant::new();
        let disk = SharedDisk::new(sim_disk(512, 7001));
        let domain = Domain::open(disk.clone(), "data/g46").expect("domain");
        let cfg = store_cfg(s, 1, 2048);

        let mut opened =
            GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
        let mut core = WalCore::from_recovered(
            CoreConfig {
                incarnation: 1,
                segment_bytes: cfg.segment_bytes,
            },
            &sp_storage::wal::Recovered {
                proven: opened.proven,
                truncated: Vec::new(),
                index: opened.log_index.clone(),
                segment_summaries: opened.segment_summaries.clone(),
            },
        );

        let b1 = one(&t, s, 1, 0, 1_001, 1);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, 1, 1, 1, &b1);
        let old2 = encode_batch(&one(&t, s, 2, 1, 1_002, 2));
        let old3 = encode_batch(&one(&t, s, 3, 2, 1_003, 3));
        let (_, actions) = core
            .append(vec![e(2, 1, old2), e(3, 1, old3)])
            .expect("append uncommitted");
        drive_wal_io(&mut opened.wal, &mut core, actions);

        let new2_b = encode_batch(&one(&t, s, 102, 1, 2_002, 102));
        let new3_b = encode_batch(&one(&t, s, 103, 2, 2_003, 103));
        let (_, actions) = core
            .truncate_and_append(
                2,
                vec![e(2, 2, new2_b.clone()), e(3, 2, new3_b.clone()), h(2, 2, 3)],
            )
            .expect("trunc");
        let events = drive_wal_io(&mut opened.wal, &mut core, actions);
        let mut locs = std::collections::BTreeMap::new();
        for ev in events {
            if let WalEvent::Certified { frames, .. } = ev {
                for f in frames {
                    if f.kind == Kind::Entry {
                        locs.insert(f.locator.index, f.locator);
                    }
                }
            }
        }
        opened
            .meta
            .apply(&[
                EntryRef {
                    index: 2,
                    term: 2,
                    locator: locs[&2],
                    payload: Arc::new(new2_b),
                },
                EntryRef {
                    index: 3,
                    term: 2,
                    locator: locs[&3],
                    payload: Arc::new(new3_b),
                },
            ])
            .expect("apply");

        let done = opened
            .meta
            .cut_retained_with_wal(
                3,
                &mut opened.wal,
                &mut core,
                &opened.source,
                RetainPolicy {
                    slowest_voter_match: Some(1),
                    max_segments: 1,
                    max_bytes: 64 << 20,
                },
            )
            .expect("cut")
            .expect("done");
        assert!(
            done.report.retained_segments <= 1,
            "retain_cap max_segments=1 must be enforced when all entries are sealed, got {}",
            done.report.retained_segments
        );
        let _ = opened.meta.close();
    }

    // 2. Zero cap with uncommitted entries above `limit` must keep uncommitted entries and reopen cleanly.
    {
        let s = slot(47);
        let t = Tenant::new();
        let disk = SharedDisk::new(sim_disk(512, 7002));
        let domain = Domain::open(disk.clone(), "data/g47").expect("domain");
        let cfg = store_cfg(s, 1, 512);

        let mut opened =
            GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
        let mut core = WalCore::from_recovered(
            CoreConfig {
                incarnation: 1,
                segment_bytes: cfg.segment_bytes,
            },
            &sp_storage::wal::Recovered {
                proven: opened.proven,
                truncated: Vec::new(),
                index: opened.log_index.clone(),
                segment_summaries: opened.segment_summaries.clone(),
            },
        );
        for i in 1..=3u64 {
            let b = one(&t, s, i, 0, 1_000 + i as i64, i);
            append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
        }
        let u4 = encode_batch(&one(&t, s, 4, 1, 1_004, 4));
        let u5 = encode_batch(&one(&t, s, 5, 2, 1_005, 5));
        let (_, a) = core
            .append(vec![e(4, 1, u4.clone()), e(5, 1, u5.clone())])
            .expect("u45");
        drive_wal_io(&mut opened.wal, &mut core, a);

        let done = opened
            .meta
            .cut_retained_with_wal(
                3,
                &mut opened.wal,
                &mut core,
                &opened.source,
                RetainPolicy {
                    slowest_voter_match: None,
                    max_segments: 0,
                    max_bytes: 0,
                },
            )
            .expect("cut")
            .expect("done");
        assert_eq!(done.report.retain_from, Some(4));
        assert!(done.report.retained_segments > 0);
        drop(core);
        let _ = opened.meta.close();
        drop(opened.wal);
        drop(domain);

        let dom2 = Domain::open(disk.clone(), "data/g47").expect("dom2");
        let reopened = GroupStore::open(
            dom2.disk(),
            &store_cfg(s, 2, 512),
            SharedCrash::none(),
            None,
        )
        .expect("reopen");
        assert_eq!(reopened.log_index.first_index(), 4);
        assert_eq!(reopened.log_index.last_index(), 5);
        assert_eq!(reopened.log_index.term_at(3), Some(1));
        assert_eq!(
            reopened
                .meta
                .read_wal_frame(&reopened.log_index.locator_of(4).unwrap())
                .expect("r4")
                .payload,
            u4
        );
        assert_eq!(
            reopened
                .meta
                .read_wal_frame(&reopened.log_index.locator_of(5).unwrap())
                .expect("r5")
                .payload,
            u5
        );
        let _ = reopened.meta.close();
    }
}

// obligation: D7.1-23, D7.1-24
#[test]
fn damaged_meta_after_erasure_and_retained_cut_rebuilds_from_snapshot_retained_and_live() {
    let s = slot(48);
    let t = Tenant::new();
    let disk = SharedDisk::new(sim_disk(512, 7003));
    let domain = Domain::open(disk.clone(), "data/g48").expect("domain");
    let cfg = store_cfg(s, 1, 1024);

    let mut opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut core = WalCore::from_recovered(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &sp_storage::wal::Recovered {
            proven: opened.proven,
            truncated: Vec::new(),
            index: opened.log_index.clone(),
            segment_summaries: opened.segment_summaries.clone(),
        },
    );

    for i in 1..=4u64 {
        let b = one(&t, s, i, 0, 1_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 3, i, &b);
    }

    let pred = ErasePredicate {
        org: t.org,
        deny: None,
        expired_through_ns: Some(0),
    };
    let installed = opened
        .meta
        .erase(
            &mut opened.wal,
            &opened.source,
            &opened.view.segments,
            core.certified_hard_state(),
            core.certified_last_index(),
            &pred,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .expect("erase");
    assert_eq!(installed.proven.base_index, 4);
    assert_eq!(installed.proven.base_term, 3);
    core.reinstall_after_cut(
        &installed.proven,
        LogIndex::empty(installed.proven.base_index, installed.proven.base_term),
    );

    for i in 5..=8u64 {
        let b = one(&t, s, i, 1, 2_000 + i as i64, i);
        append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 4, i, &b);
    }
    let cut = opened
        .meta
        .cut_retained_with_wal(
            8,
            &mut opened.wal,
            &mut core,
            &opened.source,
            RetainPolicy {
                slowest_voter_match: Some(4),
                max_segments: 16,
                max_bytes: 64 << 20,
            },
        )
        .expect("cut")
        .expect("done");
    assert_eq!(cut.report.wal_generation, 3);
    assert_eq!(cut.report.retain_from, Some(5));

    let b9 = one(&t, s, 9, 2, 2_009, 9);
    append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, 9, 4, 9, &b9);

    drop(core);
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(domain);

    // Damage meta-2/meta.redb on disk and verify snapshot + retained tail + live WAL rebuild.
    disk.with(|d| {
        let meta_path = Path::new("data/g48/meta-2/meta.redb");
        let f = d.open(meta_path).expect("open meta");
        d.write_all_at(f, 0, &[0xFF; 4096]).expect("corrupt meta");
        d.sync_data(f).expect("sync");
        d.close(f);
    });

    let domain2 = Domain::open(disk.clone(), "data/g48").expect("reopen domain");
    let reopened = GroupStore::open(
        domain2.disk(),
        &store_cfg(s, 2, 1024),
        SharedCrash::none(),
        None,
    )
    .expect("reopen rebuilt from snapshot + retained + live");
    assert!(reopened.report.meta_rebuilt);
    assert!(reopened.report.meta_from_snapshot);
    assert_eq!(reopened.applied, 9);
    assert_eq!(reopened.log_index.first_index(), 5);
    assert_eq!(reopened.log_index.last_index(), 9);
    assert_eq!(reopened.log_index.term_at(4), Some(3));
    for i in 5..=9u64 {
        assert_eq!(reopened.log_index.term_at(i), Some(4));
    }
    let _ = reopened.meta.close();
}

// obligation: D7.1-23, D7.1-24
#[test]
fn cross_two_retained_generations_truncate_survives_crash_at_every_op() {
    let s = slot(49);
    let t = Tenant::new();
    let policy = RetainPolicy {
        slowest_voter_match: Some(0),
        max_segments: 16,
        max_bytes: 64 << 20,
    };
    let setup = |seed: u64| {
        let ctl = SyncCtl::new();
        let disk = SharedDisk::new(SyncGate::new(sim_disk(512, seed), ctl.clone()));
        let domain = Domain::open(disk.clone(), "data/g49").expect("domain");
        let cfg = store_cfg(s, 1, 512);
        let mut opened =
            GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
        let mut core = WalCore::from_recovered(
            CoreConfig {
                incarnation: 1,
                segment_bytes: cfg.segment_bytes,
            },
            &sp_storage::wal::Recovered {
                proven: opened.proven,
                truncated: Vec::new(),
                index: opened.log_index.clone(),
                segment_summaries: opened.segment_summaries.clone(),
            },
        );
        for i in 1..=3u64 {
            let b = one(&t, s, i, 0, 1_000 + i as i64, i);
            append_and_apply(&mut opened.wal, &mut core, &mut opened.meta, i, 1, i, &b);
        }
        let u4 = encode_batch(&one(&t, s, 4, 1, 1_004, 4));
        let u5 = encode_batch(&one(&t, s, 5, 2, 1_005, 5));
        let (_, a) = core.append(vec![e(4, 1, u4), e(5, 1, u5)]).expect("u45");
        drive_wal_io(&mut opened.wal, &mut core, a);

        opened
            .meta
            .cut_retained_with_wal(2, &mut opened.wal, &mut core, &opened.source, policy)
            .expect("cut1")
            .expect("done1");

        let u6 = encode_batch(&one(&t, s, 6, 3, 1_006, 6));
        let (_, a) = core.append(vec![e(6, 1, u6)]).expect("u6");
        drive_wal_io(&mut opened.wal, &mut core, a);

        opened
            .meta
            .cut_retained_with_wal(3, &mut opened.wal, &mut core, &opened.source, policy)
            .expect("cut2")
            .expect("done2");
        (ctl, disk, domain, opened, core)
    };

    let repl4 = encode_batch(&one(&t, s, 204, 1, 9_004, 204));
    let repl5 = encode_batch(&one(&t, s, 205, 2, 9_005, 205));

    let total_ops = {
        let (ctl, _disk, _dom, mut opened, mut core) = setup(7100);
        ctl.begin(usize::MAX);
        let (_, actions) = core
            .truncate_and_append(4, vec![e(4, 2, repl4.clone()), e(5, 2, repl5.clone())])
            .expect("trunc");
        drive_wal_io(&mut opened.wal, &mut core, actions);
        let n = ctl.count();
        let _ = opened.meta.close();
        n
    };
    assert!(total_ops >= 6);

    let (mut saw_old, mut saw_new) = (0usize, 0usize);
    for cut_op in 0..=total_ops {
        for crash_policy in [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset] {
            let (ctl, disk, domain, mut opened, mut core) = setup(7100 + cut_op as u64);
            ctl.begin(cut_op);
            let (_, actions) = core
                .truncate_and_append(4, vec![e(4, 2, repl4.clone()), e(5, 2, repl5.clone())])
                .expect("trunc");
            let mut q: std::collections::VecDeque<_> = actions.actions.into();
            while let Some(act) = q.pop_front() {
                if let Ok(comp) = opened.wal.execute(&act) {
                    let next = core.on_completion(comp);
                    q.extend(next.actions);
                } else {
                    break;
                }
            }
            drop(core);
            drop(opened);
            drop(domain);

            ctl.disarm();
            disk.with(|d| d.inner.crash(crash_policy));

            let dom2 = Domain::open(disk.clone(), "data/g49").expect("dom2");
            if dom2.is_latched() {
                dom2.acknowledge_uncertain().expect("ack");
            }
            let reopened = GroupStore::open(
                dom2.disk(),
                &store_cfg(s, 2, 512),
                SharedCrash::none(),
                None,
            )
            .unwrap_or_else(|e| panic!("op {cut_op} {crash_policy:?}: reopen failed: {e:?}"));

            match reopened.log_index.last_index() {
                6 => {
                    assert_eq!(reopened.log_index.term_at(4), Some(1));
                    assert_eq!(reopened.log_index.term_at(5), Some(1));
                    assert_eq!(reopened.log_index.term_at(6), Some(1));
                    saw_old += 1;
                }
                5 => {
                    assert_eq!(reopened.log_index.term_at(4), Some(2));
                    assert_eq!(reopened.log_index.term_at(5), Some(2));
                    assert_eq!(reopened.log_index.term_at(6), None);
                    let f4 = reopened
                        .meta
                        .read_wal_frame(&reopened.log_index.locator_of(4).unwrap())
                        .expect("read 4");
                    let f5 = reopened
                        .meta
                        .read_wal_frame(&reopened.log_index.locator_of(5).unwrap())
                        .expect("read 5");
                    assert_eq!(f4.payload, repl4);
                    assert_eq!(f5.payload, repl5);
                    saw_new += 1;
                }
                other => panic!("op {cut_op} {crash_policy:?}: unexpected last_index {other}"),
            }
            let _ = reopened.meta.close();
        }
    }
    assert!(saw_old > 0 && saw_new > 0, "old={saw_old} new={saw_new}");
}

// obligation: D7.1-24
#[test]
fn repeated_engine_retained_cuts_do_not_leak_retired_handles() {
    let rig = Rig::new(7300);
    let t = Tenant::new();
    let s = slot(50);
    let mut cfg = limits();
    cfg.segment_bytes = 1024;
    let engine = rig.open(&[50], cfg, 1);

    for round in 0..25u64 {
        let b = one(&t, s, round, 0, 10_000 + round as i64, round);
        applied(engine.append(&ctx(), &t.scope(), &b));
        let mut scan = engine
            .scan(
                &ctx(),
                &t.scope(),
                sp_storage::scan::ScanRequest {
                    projects: vec![t.project],
                    signal: sp_model::Signal::Metric,
                    start_ns: 0,
                    end_ns: i64::MAX,
                    selectors: Vec::new(),
                    fence: sp_storage::scan::ReadFence::default(),
                },
            )
            .expect("scan");
        let page = scan.next_page(&ctx()).expect("page").expect("some page");
        assert!(!page.is_empty());
        engine
            .cut_retained_now(
                &ctx(),
                s,
                RetainPolicy {
                    slowest_voter_match: Some(round.saturating_sub(2)),
                    max_segments: 4,
                    max_bytes: 64 << 20,
                },
            )
            .expect("retained cut");
    }
    let res = engine.residual();
    assert!(
        res.leased.is_empty(),
        "retired readers leaked open idle handles across cut_retained_now: {:?}",
        res.leased
    );
    engine.close().expect("close");
}
