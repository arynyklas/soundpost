//! Production & process-kill tests for coordinated multi-voter erasure in `sp-storage` (Task 2.21).
//!
//! Covers:
//! * `O43-1` (production): Phase 2 mode validation (entity-mode refusal with typed
//!   `Cause::Unsupported`), pinned-header suffix proof (`decode_probe`), voter-local own-files
//!   erasure & canary check, and replaced-disk inherits zero acknowledgements.
//! * `O110-8` (`kind=process-kill suite=erase-voters-kill`): real Linux `SIGKILL` at every
//!   coordinated erase step (`ERASE_CUT_POINTS`: `snapshot_sealed`, `wal_suffix_carried`,
//!   `generation_staged`, `root_committed`, `reclaimed`) converges on rerun in a fresh process,
//!   never serves a torn or old generation, preserves carried proven-free suffix entries, and
//!   leaves zero erased canary bytes on ext4.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use sp_auth::PolicyEpoch;
use sp_auth::testing::issue_erase;
use sp_durablefs::{Domain, DomainDisk, DurableDisk};
use sp_model::{
    Code, Id, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, hash_canonical,
};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::apply::EntryRef;
use sp_storage::compact::{CompactionPolicy, build_compaction_off_owner, plan_compaction};
use sp_storage::deny::{DeletePredicate, fence_payload};
use sp_storage::entry::{EntityKind, ErasureModePredicate, encode_batch};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_cut::{
    ERASE_CUT_POINTS, LocalCutInput, SuffixEntry, SuffixProof, prove_suffix_free, select_local_cut,
};
use sp_storage::erase_guard::NoGuard;
use sp_storage::erase_voter::{
    ErasePhase, VoterErasureAck, VoterErasureOp, VoterErasureState, load_voter_erasure_state,
    save_voter_erasure_state,
};
use sp_storage::segment::{SegmentEncoding, SegmentSet};
use sp_storage::sim_suite::SharedDisk;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::view::View;
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const SLOT: u16 = 11;
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn sim_disk(seed: u64) -> SharedDisk<SimDisk> {
    SharedDisk::new(SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    ))
}

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn slot() -> RouteSlot {
    RouteSlot::new(SLOT).expect("slot")
}

fn routed_key(org: Id, project: Id, n: usize) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("ev-log-{n}-{i}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Log, &key) == slot() {
            return key;
        }
    }
    unreachable!("routing covers every slot")
}

fn make_batch(org: Id, project: Id, no: u64, time_ns: i64, body: &[u8]) -> NormalizedBatch {
    let source = id(3);
    let producer = id(4);
    let batch_id = {
        let mut b = [0u8; 16];
        b[0] = 0x55;
        b[1] = org.as_bytes()[0];
        b[2] = project.as_bytes()[0];
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("batch id")
    };
    let res_id = {
        let mut b = [0u8; 16];
        b[0] = 0x77;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("res id")
    };
    let rec = Record {
        kind: Signal::Log,
        owner_key: routed_key(org, project, no as usize),
        time_ns,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Body(body.to_vec()),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: slot(),
        batch: batch_id,
        hash: hash_canonical(format!("{{\"n\":{no}}}").as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0xab; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn append_entries_to_wal<X>(
    wal: &mut sp_storage::wal::WalIo<DomainDisk<X>, SharedCrash>,
    core: &mut WalCore,
    entries: &[(u64, u64, Vec<u8>)],
    commit: u64,
) where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let mut inputs = Vec::with_capacity(entries.len() + 1);
    for (idx, term, payload) in entries {
        inputs.push(Input::Entry {
            index: *idx,
            term: *term,
            payload: payload.clone(),
        });
    }
    inputs.push(Input::HardState(HardState {
        term: entries.last().map_or(1, |(_, t, _)| *t),
        vote: 1,
        commit,
    }));
    let (_, mut pending) = core.append(inputs).expect("wal append");
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = wal.execute(action).expect("wal execute");
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
}

/// Recursively collects `(relative_path, raw_bytes)` for every regular file under `dir` on `disk`.
fn collect_disk_files<X: DurableDisk>(disk: &mut X, dir: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(cur) = stack.pop() {
        let p = Path::new(&cur);
        for name in disk.list(p).unwrap_or_default() {
            let full = format!("{cur}/{name}");
            let fp = Path::new(&full);
            if let Ok(f) = disk.open(fp) {
                let len = disk.len(f).unwrap_or(0) as usize;
                let mut buf = vec![0u8; len];
                if len > 0 {
                    let _ = disk.read_exact_at(f, 0, &mut buf);
                }
                disk.close(f);
                out.push((full, buf));
            }
        }
        for sub in disk.list_other(p).unwrap_or_default() {
            stack.push(format!("{cur}/{sub}"));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Counts occurrences of `needle` across raw bytes of every file AND inside decoded zstd/paged
/// segment pages so compressed canary bytes cannot hide from raw byte inspection.
fn count_canary_everywhere(files: &[(String, Vec<u8>)], needle: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    for (path, bytes) in files {
        if bytes.windows(needle.len()).any(|w| w == needle) {
            hits.push(format!("raw:{path}"));
            continue;
        }
        if path.ends_with(".seg")
            && let Ok((_, rows)) = sp_storage::segment::decode(bytes)
            && rows.iter().any(|r| {
                matches!(&r.record.payload, Payload::Body(b) if b.windows(needle.len()).any(|w| w == needle))
            })
        {
            hits.push(format!("seg:{path}"));
        }
    }
    hits
}

// obligation: O43-1
#[test]
fn an_entity_mode_predicate_is_refused_by_phase_2_erasure_with_a_typed_error() {
    let org_dead = id(10);
    let org_keep = id(20);
    let proj_dead = id(11);
    let proj_keep = id(21);

    let entity_pred = ErasureModePredicate::Entity {
        org: org_dead,
        project: proj_dead,
        kind: EntityKind::Replay,
        entity_id: id(88),
    };

    // 1. Pinned-header suffix prover refuses entity-mode predicates with typed non-retryable Unsupported.
    let err = prove_suffix_free(&entity_pred, &[]).expect_err("entity mode must be refused");
    assert_eq!(err.code(), Code::Unsupported);
    assert_eq!(err.code(), Code::Unsupported);
    assert!(!err.retryable());

    // 2. Local cut selector refuses entity-mode predicates with Cause::Unsupported.
    let err = select_local_cut(
        &LocalCutInput {
            wal_base: 0,
            wal_last: 2,
            applied: 2,
            deny_fence_index: 2,
            predicate: entity_pred,
        },
        &[],
    )
    .expect_err("select_local_cut must refuse entity mode");
    assert_eq!(err.code(), Code::Unsupported);

    // 3. ErasePredicate::from_mode refuses entity-mode predicates.
    let err =
        ErasePredicate::from_mode(&entity_pred).expect_err("ErasePredicate must refuse entity");
    assert_eq!(err.code(), Code::Unsupported);

    // 4. VoterErasureState refuses entity-mode predicates without marking dirty state or debt.
    let mut voter = VoterErasureState::new(1, 1, 1);
    let op = VoterErasureOp {
        op_id: id(99),
        coverage_epoch: 1,
        deny_fence_index: 2,
        deny_epoch: 1,
        predicate: entity_pred,
    };
    let err = voter
        .on_deny_fence_applied(op, true)
        .expect_err("voter state must refuse entity mode");
    assert_eq!(err.code(), Code::Unsupported);
    assert_eq!(voter.phase, ErasePhase::None);
    assert!(!voter.local_debt);
    assert!(voter.active_op.is_none());

    // 5. Real MetaSide::erase_coordinated refuses entity mode without touching files or generation.
    let disk = sim_disk(0xE001);
    let domain = Domain::open(disk, "voter1").expect("open domain");
    let cfg = StoreConfig {
        slot: slot(),
        group: group_id(slot()),
        incarnation: 1,
        segment_bytes: 64 * 1024,
        domain: "voter1".to_owned(),
    };
    let Opened {
        mut wal,
        mut meta,
        proven,
        source,
        view,
        ..
    } = GroupStore::open_replicated(domain.disk(), &cfg, SharedCrash::none(), None).expect("open");
    let mut wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg.segment_bytes,
        },
        &proven,
    );
    let b1 = encode_batch(&make_batch(org_dead, proj_dead, 1, 1_000, b"entity-data"));
    append_entries_to_wal(&mut wal, &mut wal_core, &[(1, 1, b1.clone())], 1);
    let loc1 = wal_core.log_index().locator_of(1).expect("loc1");
    meta.apply(&[EntryRef {
        index: 1,
        term: 1,
        locator: loc1,
        payload: Arc::new(b1),
    }])
    .expect("apply 1");

    let gen_before = meta.wal_generation();
    let err = meta
        .erase_coordinated(
            &mut wal,
            &source,
            &view.segments,
            wal_core.certified_hard_state(),
            1,
            1,
            1,
            &[],
            &entity_pred,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .err()
        .expect("erase_coordinated must refuse entity mode");
    assert_eq!(err.code(), Code::Unsupported);
    assert_eq!(meta.wal_generation(), gen_before);

    // 6. All three Phase 2 modes (`retire_org`, `retire_project`, `historical_range`) are accepted
    //    and accurately distinguish matching vs proven-free suffix entries via pinned header probe.
    let keep_batch = encode_batch(&make_batch(org_keep, proj_keep, 2, 5_000, b"keep-payload"));
    let dead_batch = encode_batch(&make_batch(org_dead, proj_dead, 3, 2_000, b"dead-payload"));
    let keep_suffix = vec![SuffixEntry {
        index: 2,
        term: 1,
        payload: keep_batch,
    }];
    let dead_suffix = vec![SuffixEntry {
        index: 3,
        term: 1,
        payload: dead_batch,
    }];
    let phase2_modes = [
        ErasureModePredicate::RetireOrg { org: org_dead },
        ErasureModePredicate::RetireProject {
            org: org_dead,
            project: proj_dead,
        },
        ErasureModePredicate::HistoricalRange {
            org: org_dead,
            project: proj_dead,
            signal: Signal::Log,
            start_ns: 1_000,
            end_ns: 3_000,
        },
    ];
    for mode in phase2_modes {
        assert_eq!(
            prove_suffix_free(&mode, &keep_suffix).expect("keep suffix"),
            SuffixProof::ProvenFree { checked: 1 }
        );
        assert!(matches!(
            prove_suffix_free(&mode, &dead_suffix).expect("dead suffix"),
            SuffixProof::MayMatch {
                blocking_index: 3,
                ..
            }
        ));
    }
}

// obligation: O43-1
#[test]
fn a_replaced_disk_inherits_no_acknowledgement() {
    let org_dead = id(31);
    let proj_dead = id(32);
    let org_keep = id(33);
    let proj_keep = id(34);
    let op_id = id(35);
    let dead_canary = b"CANARY-REPLACED-DISK-DEAD-9911";
    let keep_canary = b"CANARY-REPLACED-DISK-KEEP-4422";

    // Voter 1 on disk incarnation 1 writes dead + keep data, compacts into zstd pages,
    // replicates a deny fence, admits a non-matching suffix entry (index 4), switches
    // generation carrying that suffix, reclaims all superseded files, and builds its ack.
    let disk1 = sim_disk(0xE002);
    let domain1 = Domain::open(disk1.clone(), "v1-inc1").expect("open inc1");
    let cfg1 = StoreConfig {
        slot: slot(),
        group: group_id(slot()),
        incarnation: 1,
        segment_bytes: 64 * 1024,
        domain: "v1-inc1".to_owned(),
    };
    let Opened {
        mut wal,
        mut meta,
        proven,
        source,
        mut view,
        ..
    } = GroupStore::open_replicated(domain1.disk(), &cfg1, SharedCrash::none(), None)
        .expect("open");
    let mut wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: cfg1.segment_bytes,
        },
        &proven,
    );

    let b1 = encode_batch(&make_batch(org_dead, proj_dead, 1, 10_000, dead_canary));
    let b2 = encode_batch(&make_batch(org_keep, proj_keep, 2, 20_000, keep_canary));
    let cap = issue_erase(org_dead, id(3), PolicyEpoch::new(2));
    let fence = fence_payload(
        &cap,
        op_id,
        &[DeletePredicate::Project { project: proj_dead }],
    )
    .expect("fence");
    let b4_suffix = encode_batch(&make_batch(
        org_keep,
        proj_keep,
        4,
        40_000,
        b"SUFFIX-CARRIED-KEEP",
    ));

    // Append entries 1, 2, 3 (fence), AND 4 (unapplied proven-free suffix!).
    append_entries_to_wal(
        &mut wal,
        &mut wal_core,
        &[
            (1, 1, b1.clone()),
            (2, 1, b2.clone()),
            (3, 1, fence.clone()),
            (4, 1, b4_suffix.clone()),
        ],
        3,
    );
    // Apply 1, 2, cut + compact to zstd pages, then apply 3 (deny fence). Leave 4 in suffix!
    for (idx, payload) in [(1u64, b1), (2, b2)] {
        let loc = wal_core.log_index().locator_of(idx).expect("loc");
        meta.apply(&[EntryRef {
            index: idx,
            term: 1,
            locator: loc,
            payload: Arc::new(payload),
        }])
        .expect("apply");
    }
    let cut1 = meta.cut(2).expect("cut 2").expect("cut done");
    let mut segs = view.segments.segments.clone();
    segs.extend(cut1.segments);
    let view_arc = Arc::new(View {
        group: group_id(slot()),
        era: meta.wal_generation(),
        cut: 2,
        window: view.window.clone(),
        segments: Arc::new(SegmentSet { segments: segs }),
    });
    // Compact into zstd pages so canary is also compressed inside a sealed page!
    if let Some(plan) = plan_compaction(
        &view_arc,
        Arc::new(sp_storage::deny::DenySet::default()),
        CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
    ) {
        let prepared = build_compaction_off_owner(plan, |p| source.read_full_segment(p))
            .expect("build compaction");
        if let sp_storage::compact::CompactionOutcome::Done(done) = meta
            .publish_compaction(prepared)
            .expect("publish compaction")
        {
            let mut next_segs = view_arc.segments.segments.clone();
            next_segs.retain(|s| !done.removed.contains(&s.path));
            next_segs.extend(done.added);
            view = View {
                group: group_id(slot()),
                era: view_arc.era,
                cut: 2,
                window: view_arc.window.clone(),
                segments: Arc::new(SegmentSet {
                    segments: next_segs,
                }),
            };
        }
    } else {
        view = (*view_arc).clone();
    }

    let loc3 = wal_core.log_index().locator_of(3).expect("loc3");
    meta.apply(&[EntryRef {
        index: 3,
        term: 1,
        locator: loc3,
        payload: Arc::new(fence),
    }])
    .expect("apply fence");

    let mode = ErasureModePredicate::RetireOrg { org: org_dead };
    let suffix = meta
        .read_wal_suffix(wal_core.log_index(), 3, 4)
        .expect("read suffix");
    assert_eq!(suffix.len(), 1);
    assert_eq!(suffix[0].index, 4);

    let mut voter1 = VoterErasureState::new(1, 1, meta.wal_generation());
    voter1
        .on_deny_fence_applied(
            VoterErasureOp {
                op_id,
                coverage_epoch: 1,
                deny_fence_index: 3,
                deny_epoch: 1,
                predicate: mode,
            },
            true,
        )
        .expect("begin erase");
    let pass_debt = voter1.debt_epoch;

    let installed = meta
        .erase_coordinated(
            &mut wal,
            &source,
            &view.segments,
            wal_core.certified_hard_state(),
            3,
            3,
            1,
            &suffix,
            &mode,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .expect("coordinated erase");
    assert_eq!(installed.carried_suffix.len(), 1);
    assert_eq!(installed.carried_suffix[0].0, 4);
    assert_eq!(installed.proven.base_index, 3);
    assert_eq!(installed.proven.last_index, 4);
    let new_gen = installed.era;
    drop(installed);

    voter1.on_switched(new_gen, 3);
    let reclaimed = meta
        .reclaim(slot(), &BTreeSet::new(), &NoGuard)
        .expect("reclaim");
    assert!(reclaimed.held.is_empty(), "held: {:?}", reclaimed.held);
    assert!(voter1.on_reclaimed(pass_debt, 0, false, false));
    let ack1 = voter1.try_build_ack(3).expect("ack from inc 1");
    assert_eq!(ack1.voter, 1);
    assert_eq!(ack1.incarnation, 1);
    assert_eq!(ack1.generation, new_gen);
    assert_eq!(ack1.cut, 3);
    assert_eq!(ack1.install_counter, 0);
    assert_eq!(ack1.op_id, op_id);
    assert_eq!(ack1.coverage_epoch, 1);

    // Canonical ack codec roundtrip + tamper detection.
    let encoded_ack = ack1.encode();
    assert_eq!(encoded_ack.len(), VoterErasureAck::ENCODED_LEN);
    assert_eq!(
        VoterErasureAck::decode(&encoded_ack).expect("decode ack"),
        ack1
    );
    let mut bad_ack = encoded_ack.clone();
    bad_ack[10] ^= 0x01;
    assert!(VoterErasureAck::decode(&bad_ack).is_err());

    save_voter_erasure_state(&mut meta.disk_handle(), &voter1).expect("save ERASE_STATE");
    let loaded = load_voter_erasure_state(&mut meta.disk_handle())
        .expect("load")
        .expect("some");
    assert_eq!(loaded, voter1);

    // Canary scan on voter 1's disk: ZERO dead bytes anywhere (raw or compressed), KEEP intact!
    let mut inspect_disk = disk1.clone();
    let files = collect_disk_files(&mut inspect_disk, "v1-inc1");
    let dead_hits = count_canary_everywhere(&files, dead_canary);
    assert!(
        dead_hits.is_empty(),
        "dead canary survived coordinated erase + reclaim: {dead_hits:?}"
    );
    let keep_hits = count_canary_everywhere(&files, keep_canary);
    assert!(!keep_hits.is_empty(), "keep canary must survive");
    let suffix_hits = count_canary_everywhere(&files, b"SUFFIX-CARRIED-KEEP");
    assert!(
        !suffix_hits.is_empty(),
        "carried suffix entry must survive in new WAL"
    );

    // Disk replacement: fresh disk with voter=1, incarnation=2 inherits ZERO acknowledgements!
    let disk2 = sim_disk(0xE003);
    let domain2 = Domain::open(disk2, "v1-inc2").expect("open inc2");
    let cfg2 = StoreConfig {
        slot: slot(),
        group: group_id(slot()),
        incarnation: 2,
        segment_bytes: 64 * 1024,
        domain: "v1-inc2".to_owned(),
    };
    let Opened { meta: meta2, .. } =
        GroupStore::open_replicated(domain2.disk(), &cfg2, SharedCrash::none(), None)
            .expect("open replaced disk");
    assert!(
        load_voter_erasure_state(&mut meta2.disk_handle())
            .expect("load replaced")
            .is_none(),
        "replaced disk must have no inherited ERASE_STATE"
    );
    let voter1_replaced = VoterErasureState::new(1, 2, meta2.wal_generation());
    assert!(voter1_replaced.standing_ack.is_none());
    assert!(voter1_replaced.own_reclaimed.is_none());
    assert!(voter1_replaced.completed_ops.is_empty());
    assert_ne!(voter1_replaced.incarnation, ack1.incarnation);
}

// ------------------------------------------------------------------------------------------------
// Real Linux ext4 SIGKILL process-kill suite (`erase-voters-kill`, O110-8)
// ------------------------------------------------------------------------------------------------

mod kill {
    #[cfg(target_os = "linux")]
    use std::collections::BTreeSet;
    #[cfg(target_os = "linux")]
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::sync::Arc;

    #[cfg(target_os = "linux")]
    use sp_auth::PolicyEpoch;
    #[cfg(target_os = "linux")]
    use sp_auth::testing::issue_erase;
    #[cfg(target_os = "linux")]
    use sp_durablefs::{CrashPoints, Domain, HookCrash, LinuxDisk, child_scenario, report_result};
    #[cfg(target_os = "linux")]
    use sp_storage::apply::EntryRef;
    #[cfg(target_os = "linux")]
    use sp_storage::deny::{DeletePredicate, fence_payload};
    #[cfg(target_os = "linux")]
    use sp_storage::entry::{ErasureModePredicate, encode_batch};
    #[cfg(target_os = "linux")]
    use sp_storage::erase_cut::ERASE_CUT_POINTS;
    #[cfg(target_os = "linux")]
    use sp_storage::erase_guard::NoGuard;
    #[cfg(target_os = "linux")]
    use sp_storage::erase_voter::{
        ErasePhase, VoterErasureOp, VoterErasureState, load_voter_erasure_state,
        save_voter_erasure_state,
    };
    #[cfg(target_os = "linux")]
    use sp_storage::segment::SegmentSet;
    #[cfg(target_os = "linux")]
    use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
    #[cfg(target_os = "linux")]
    use sp_storage::wal::{CoreConfig, WalCore};

    #[cfg(target_os = "linux")]
    use super::{append_entries_to_wal, count_canary_everywhere, id, make_batch, slot};

    pub const POINTS: [&str; 5] = super::ERASE_CUT_POINTS;

    #[cfg(target_os = "linux")]
    const DEAD_CANARY: &[u8] = b"KILL-VOTER-DEAD-CANARY-7733";
    #[cfg(target_os = "linux")]
    const KEEP_CANARY: &[u8] = b"KILL-VOTER-KEEP-CANARY-8844";
    #[cfg(target_os = "linux")]
    const SUFFIX_CANARY: &[u8] = b"KILL-VOTER-CARRIED-SUFFIX-9955";

    #[cfg(target_os = "linux")]
    fn collect_linux_files(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file()
                    && let Ok(bytes) = std::fs::read(&p)
                {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .into_owned();
                    out.push((rel, bytes));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[cfg(target_os = "linux")]
    fn blocked_run(root: &str, point: &str) -> String {
        let org_dead = id(61);
        let proj_dead = id(62);
        let org_keep = id(63);
        let proj_keep = id(64);
        let op_id = id(65);
        let mode = ErasureModePredicate::RetireOrg { org: org_dead };

        let disk = match LinuxDisk::new(Path::new(root)) {
            Ok(d) => d,
            Err(e) => return format!("open linux disk: {e}"),
        };
        let domain = match Domain::open(disk, "voter") {
            Ok(d) => d,
            Err(e) => return format!("open domain: {e}"),
        };
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: 1,
            segment_bytes: 64 * 1024,
            domain: "voter".to_owned(),
        };
        // Seed initial state cleanly BEFORE arming the crash hook so SIGKILL fires strictly inside
        // the coordinated erasure / reclamation step.
        let crash = SharedCrash::new(HookCrash::new(point, std::io::stdout()));
        let Opened {
            mut wal,
            mut meta,
            proven,
            source,
            mut view,
            ..
        } = GroupStore::open_replicated(domain.disk(), &cfg, crash.clone(), None)
            .expect("open group store");
        let mut wal_core = WalCore::new(
            CoreConfig {
                incarnation: 1,
                segment_bytes: cfg.segment_bytes,
            },
            &proven,
        );
        let b1 = encode_batch(&make_batch(org_dead, proj_dead, 1, 10_000, DEAD_CANARY));
        let b2 = encode_batch(&make_batch(org_keep, proj_keep, 2, 20_000, KEEP_CANARY));
        let cap = issue_erase(org_dead, id(3), PolicyEpoch::new(2));
        let fence = fence_payload(
            &cap,
            op_id,
            &[DeletePredicate::Project { project: proj_dead }],
        )
        .expect("fence");
        let b4 = encode_batch(&make_batch(org_keep, proj_keep, 4, 40_000, SUFFIX_CANARY));
        append_entries_to_wal(
            &mut wal,
            &mut wal_core,
            &[
                (1, 1, b1.clone()),
                (2, 1, b2.clone()),
                (3, 1, fence.clone()),
                (4, 1, b4),
            ],
            3,
        );
        for (idx, payload) in [(1u64, b1), (2, b2)] {
            let loc = wal_core.log_index().locator_of(idx).expect("loc");
            meta.apply(&[EntryRef {
                index: idx,
                term: 1,
                locator: loc,
                payload: Arc::new(payload),
            }])
            .expect("apply");
        }
        let cut1 = meta.cut(2).expect("cut").expect("cut done");
        let mut segs = view.segments.segments.clone();
        segs.extend(cut1.segments);
        view.segments = Arc::new(SegmentSet { segments: segs });
        let loc3 = wal_core.log_index().locator_of(3).expect("loc3");
        meta.apply(&[EntryRef {
            index: 3,
            term: 1,
            locator: loc3,
            payload: Arc::new(fence),
        }])
        .expect("apply fence");

        // Persist durable ERASE_STATE marking local erasure debt AND pending switch intent BEFORE
        // starting the pass so recovery after SIGKILL at `root_committed` reconciles unambiguously.
        let mut state = VoterErasureState::new(1, 1, meta.wal_generation());
        state
            .on_deny_fence_applied(
                VoterErasureOp {
                    op_id,
                    coverage_epoch: 1,
                    deny_fence_index: 3,
                    deny_epoch: 1,
                    predicate: mode,
                },
                true,
            )
            .expect("begin erase");
        state.begin_switch_intent(meta.next_file_generation(), 3);
        save_voter_erasure_state(&mut meta.disk_handle(), &state).expect("save ERASE_STATE");

        let suffix = meta
            .read_wal_suffix(wal_core.log_index(), 3, 4)
            .expect("suffix");
        let pass_debt = state.debt_epoch;
        let installed = meta
            .erase_coordinated(
                &mut wal,
                &source,
                &view.segments,
                wal_core.certified_hard_state(),
                3,
                3,
                1,
                &suffix,
                &mode,
                &|| Ok(()),
                &|_| Ok(()),
            )
            .expect("erase_coordinated");
        let new_gen = installed.era;
        drop(installed);
        state.on_switched(new_gen, 3);
        save_voter_erasure_state(&mut meta.disk_handle(), &state).expect("save switched");

        let _ = meta
            .reclaim(slot(), &BTreeSet::new(), &NoGuard)
            .expect("reclaim");
        state.on_reclaimed(pass_debt, 0, false, false);
        let _ = state.try_build_ack(3);
        save_voter_erasure_state(&mut meta.disk_handle(), &state).expect("save reclaimed");
        crash.hit("done_unexpected");
        format!("crash point {point} never fired!")
    }

    #[cfg(target_os = "linux")]
    fn check(root: &str, point: &str) -> String {
        let org_dead = id(61);
        let org_keep = id(63);
        let proj_keep = id(64);
        let op_id = id(65);
        let mode = ErasureModePredicate::RetireOrg { org: org_dead };

        let disk = match LinuxDisk::new(Path::new(root)) {
            Ok(d) => d,
            Err(e) => return format!("reopen linux disk failed: {e}"),
        };
        let domain = match Domain::open(disk, "voter") {
            Ok(d) => d,
            Err(e) => return format!("reopen domain failed: {e}"),
        };
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: 1,
            segment_bytes: 64 * 1024,
            domain: "voter".to_owned(),
        };
        let Opened {
            mut wal,
            mut meta,
            proven,
            log_index,
            source,
            view,
            applied,
            report,
            wal_entries,
            ..
        } = match GroupStore::open_replicated(domain.disk(), &cfg, SharedCrash::none(), None) {
            Ok(o) => o,
            Err(e) => return format!("reopen store failed at {point}: {e:?}"),
        };
        // Never serve an old generation once `root_committed` or `reclaimed` fired!
        if (point == "root_committed" || point == "reclaimed") && report.file_generation < 2 {
            return format!(
                "served old file_generation={} after kill at {point}",
                report.file_generation
            );
        }
        if applied != 3 {
            return format!("expected applied=3 after reopen at {point}, got {applied}");
        }
        // Carried suffix entry 4 MUST still be present in WAL!
        if !wal_entries.iter().any(|(idx, _, _, _)| *idx == 4) {
            return format!("lost carried suffix entry 4 after kill at {point}");
        }

        let mut state = match load_voter_erasure_state(&mut meta.disk_handle()) {
            Ok(Some(s)) => s,
            other => return format!("ERASE_STATE missing/corrupt after {point}: {other:?}"),
        };
        let _ = state.reconcile_after_open(report.file_generation);
        // Rerun to convergence from whatever state survived SIGKILL!
        if state.phase != ErasePhase::Switched && state.phase != ErasePhase::Reclaimed {
            let suffix = match meta.read_wal_suffix(&log_index, applied, proven.last_index) {
                Ok(s) => s,
                Err(e) => return format!("read_wal_suffix failed: {e:?}"),
            };
            let installed = match meta.erase_coordinated(
                &mut wal,
                &source,
                &view.segments,
                proven.hard_state,
                applied,
                3,
                1,
                &suffix,
                &mode,
                &|| Ok(()),
                &|_| Ok(()),
            ) {
                Ok(i) => i,
                Err(e) => return format!("rerun erase_coordinated failed: {e:?}"),
            };
            let new_gen = installed.era;
            drop(installed);
            state.on_switched(new_gen, applied);
        }
        let pass_debt = state.debt_epoch;
        let reclaimed = match meta.reclaim(slot(), &BTreeSet::new(), &NoGuard) {
            Ok(r) => r,
            Err(e) => return format!("rerun reclaim failed: {e:?}"),
        };
        if !reclaimed.held.is_empty() {
            return format!("held files remained after rerun: {:?}", reclaimed.held);
        }
        if state.phase != ErasePhase::Reclaimed && !state.on_reclaimed(pass_debt, 0, false, false) {
            return "on_reclaimed failed to clear debt".to_owned();
        }
        let ack = state
            .standing_ack
            .clone()
            .or_else(|| state.try_build_ack(applied));
        let Some(ack) = ack else {
            return format!("no VoterErasureAck produced after convergence at {point}");
        };
        if ack.generation < 2 || ack.cut != 3 || ack.op_id != op_id {
            return format!("bad ack after {point}: {ack:?}");
        }
        if let Err(e) = save_voter_erasure_state(&mut meta.disk_handle(), &state) {
            return format!("save_voter_erasure_state failed: {e:?}");
        }

        // Close handles before scanning and verifying fresh reopen + post-kill write.
        drop(wal);
        drop(meta);
        drop(source);
        drop(domain);

        // Full raw + decoded canary scan of the entire ext4 voter directory!
        let files = collect_linux_files(&Path::new(root).join("voter"));
        let dead_hits = count_canary_everywhere(&files, DEAD_CANARY);
        if !dead_hits.is_empty() {
            return format!("DEAD canary survived kill at {point}: {dead_hits:?}");
        }
        let keep_hits = count_canary_everywhere(&files, KEEP_CANARY);
        if keep_hits.is_empty() {
            return format!("KEEP canary missing after kill at {point}");
        }
        let suffix_hits = count_canary_everywhere(&files, SUFFIX_CANARY);
        if suffix_hits.is_empty() {
            return format!("SUFFIX canary missing after kill at {point}");
        }

        // Reopen one final time and append entry 5 for org_keep to prove healthy post-erase writes.
        let disk2 = match LinuxDisk::new(Path::new(root)) {
            Ok(d) => d,
            Err(e) => return format!("final reopen linux disk failed: {e}"),
        };
        let domain2 = match Domain::open(disk2, "voter") {
            Ok(d) => d,
            Err(e) => return format!("final reopen domain failed: {e}"),
        };
        let Opened {
            mut wal,
            mut meta,
            proven,
            log_index,
            segment_summaries,
            ..
        } = match GroupStore::open_replicated(domain2.disk(), &cfg, SharedCrash::none(), None) {
            Ok(o) => o,
            Err(e) => return format!("final reopen store failed: {e:?}"),
        };
        let mut wal_core = WalCore::with_index(
            CoreConfig {
                incarnation: 1,
                segment_bytes: cfg.segment_bytes,
            },
            &proven,
            log_index,
            segment_summaries,
        );
        let b5 = encode_batch(&make_batch(org_keep, proj_keep, 5, 50_000, b"POST-KILL-OK"));
        append_entries_to_wal(&mut wal, &mut wal_core, &[(5, 1, b5.clone())], 5);
        for idx in 4..=5 {
            let loc = wal_core.log_index().locator_of(idx).expect("loc");
            let payload = if idx == 4 {
                encode_batch(&make_batch(org_keep, proj_keep, 4, 40_000, SUFFIX_CANARY))
            } else {
                b5.clone()
            };
            if let Err(e) = meta.apply(&[EntryRef {
                index: idx,
                term: 1,
                locator: loc,
                payload: Arc::new(payload),
            }]) {
                return format!("post-kill apply {idx} failed: {e:?}");
            }
        }
        format!(
            "ok gen={} points={}",
            ack.generation,
            ERASE_CUT_POINTS.len()
        )
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["kill", root, point] => panic!("{}", blocked_run(root, point)),
            ["check", root, point] => report_result(&check(root, point)),
            _ => panic!("unknown crash-child scenario {scenario:?}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "the process-kill children run on Linux only"
        );
    }
}

/// Crash child entry point re-executed by [`sp_durablefs::KillHarness`].
#[test]
#[ignore = "the crash child of the erase-voters-kill process-kill test, run by KillHarness"]
fn erase_voters_kill_child_entry() {
    kill::run_from_env();
}

// obligation: O110-8 kind=process-kill suite=erase-voters-kill
#[test]
fn a_crash_at_every_erase_step_on_every_voter_converges_process_kill() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let harness =
            KillHarness::reexec("erase_voters_kill_child_entry").expect("test binary path");
        let pid = std::process::id();
        for (i, point) in kill::POINTS.iter().enumerate() {
            let root = std::env::temp_dir().join(format!("sp-erase-voters-kill-{pid}-{i}-{point}"));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create scratch dir");
            let root_str = root.to_str().expect("UTF-8 scratch path").to_owned();
            harness
                .kill_at(&["kill", &root_str, point].join("|"), point)
                .unwrap_or_else(|e| panic!("{point}: {e}"));
            let answer = harness
                .run(&["check", &root_str, point].join("|"))
                .unwrap_or_else(|e| panic!("{point}: fresh process failed: {e}"));
            assert!(answer.starts_with("ok"), "{point}: {answer}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
