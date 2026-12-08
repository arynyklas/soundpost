//! Storage-layer snapshot build, pin, chunking, and atomic single-tuple install tests (Task 2.13).
//!
//! Covers obligations `C05-5` (receiver builds its own manifest and generation root, never adopting
//! the sender's root or layout) and `D7.1-28` (off-owner snapshot derivation pinning a captured
//! applied cut, releasing pins on failure, and refusing derived state beyond the captured cut).

mod group_support;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use group_support::{ADMITTED, DEDUP, RETAIN, Tenant, batch, log_record, metric, slot};
use sp_auth::PolicyEpoch;
use sp_auth::testing::issue_erase;
use sp_durablefs::{CURRENT_FILE, Domain, MAX_MANIFEST_SEGMENTS, Member, read_file};
use sp_model::{Cause, Id, Signal, Value, sha256};
use sp_sim::{Disk, DiskConfig, Seed, SimDisk};
use sp_storage::apply::{EntryOutcome, EntryRef};
use sp_storage::deny::{DeletePredicate, fence_payload};
use sp_storage::entry::{ErasureModePredicate, encode_batch};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_guard::NoGuard;
use sp_storage::meta::ReceiptKey;
use sp_storage::residual::HeldReason;
use sp_storage::segment;
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::{
    SNAPSHOT_INSTALL_POINTS, SnapshotChunk, SnapshotChunkKind, SnapshotInstallError,
    SnapshotManifestPayload, SnapshotReceiver,
};
use sp_storage::snapshot_send::{
    DEFAULT_SNAPSHOT_CHUNK_SIZE, SnapshotBuildError, SnapshotPinTracker,
};
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const SLOT: u16 = 11;

fn open_store(
    disk: SimDisk,
    dir: &str,
    domain_name: &str,
    incarnation: u64,
) -> (Domain<SimDisk>, Opened<SimDisk>) {
    let domain = Domain::open(disk, Path::new(dir)).expect("open domain");
    let s = slot(SLOT);
    let cfg = StoreConfig {
        slot: s,
        group: group_id(s),
        incarnation,
        segment_bytes: 16 * 512,
        domain: domain_name.to_owned(),
    };
    let opened =
        GroupStore::open(domain.disk(), &cfg, SharedCrash::none(), None).expect("open group store");
    (domain, opened)
}

fn drive_wal(opened: &mut Opened<SimDisk>, core: &mut WalCore, mut pending: Actions) {
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened.wal.execute(action).expect("wal execute");
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
}

fn append_and_apply(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    term: u64,
    payload: Vec<u8>,
) -> EntryOutcome {
    let hs = HardState {
        term,
        vote: 1,
        commit: index,
    };
    let (_, actions) = core
        .append(vec![
            Input::Entry {
                index,
                term,
                payload: payload.clone(),
            },
            Input::HardState(hs),
        ])
        .expect("wal append");
    drive_wal(opened, core, actions);
    let locator = core.log_index().locator_of(index).expect("locator");
    let staged = opened
        .meta
        .apply(&[EntryRef {
            index,
            term,
            locator,
            payload: Arc::new(payload),
        }])
        .expect("meta apply");
    staged.results[0].1.clone()
}

// obligation: C05-5
#[test]
fn the_receiver_builds_its_own_layout_and_never_adopts_the_senders_root() {
    let s = slot(SLOT);
    let t = Tenant::new();
    let t2 = Tenant {
        project: Id::from_bytes([22u8; 16]).expect("id"),
        ..t
    };

    // Build sender store with multiple cuts so sender has a higher generation number,
    // multiple manifest segments, and a sender-specific domain name & root digest.
    let sender_disk = SimDisk::standalone(DiskConfig::default(), Seed(701));
    let (sender_dom, mut sender) = open_store(sender_disk, "sender/g11", "sender-domain-alpha", 1);
    let mut sender_wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &sender.proven,
    );

    let b1 = batch(
        &t,
        s,
        1,
        1,
        vec![
            log_record(&t, s, 0, 100, b"alpha-one"),
            metric(
                &t,
                s,
                0,
                100,
                Value::Float {
                    bits: 1.5_f64.to_bits(),
                },
                RETAIN,
            ),
        ],
    );
    let b2 = batch(&t, s, 2, 2, vec![log_record(&t, s, 1, 200, b"alpha-two")]);
    let b3 = batch(
        &t2,
        s,
        3,
        3,
        vec![log_record(&t2, s, 0, 300, b"beta-three")],
    );

    append_and_apply(&mut sender, &mut sender_wal_core, 1, 1, encode_batch(&b1));
    sender.meta.cut(1).expect("cut 1");
    append_and_apply(&mut sender, &mut sender_wal_core, 2, 1, encode_batch(&b2));
    sender.meta.cut(2).expect("cut 2");
    append_and_apply(&mut sender, &mut sender_wal_core, 3, 1, encode_batch(&b3));
    sender.meta.cut(3).expect("cut 3");

    // Add a deny fence at index 4 so denies, tombstones, and org_epochs are non-empty.
    let cap = issue_erase(t.org, t.source, PolicyEpoch::new(2));
    let deny_bytes = fence_payload(
        &cap,
        Id::from_bytes([99u8; 16]).expect("op"),
        &[
            DeletePredicate::Project {
                project: t2.project,
            },
            DeletePredicate::Range {
                project: t.project,
                signal: Signal::Log,
                start_ns: 0,
                end_ns: 50,
            },
        ],
    )
    .expect("fence payload");
    append_and_apply(&mut sender, &mut sender_wal_core, 4, 1, deny_bytes);
    sender.meta.cut(4).expect("cut 4");

    let conf_state = SnapshotConfState {
        voters: vec![1, 2, 3],
        learners: vec![],
        voters_outgoing: vec![],
        learners_next: vec![],
        auto_leave: false,
    };
    let hs = HardState {
        term: 1,
        vote: 1,
        commit: 4,
    };

    // Pin and derive snapshot off-owner.
    let pins = SnapshotPinTracker::new();
    let captured = sender
        .meta
        .capture_snapshot_pin(4, 1, hs, conf_state.clone(), pins.clone())
        .expect("capture pin");
    assert_eq!(pins.active_pins(), 1);
    let plan = captured.build_plan(101).expect("build plan");
    let chunks = plan
        .into_chunks(DEFAULT_SNAPSHOT_CHUNK_SIZE, 2)
        .expect("chunk snapshot");
    assert!(!chunks.is_empty());

    // Capture sender's raw CURRENT and root-* bytes for direct byte-level comparison.
    let mut s_disk = sender_dom.disk();
    let s_base = s_disk.root();
    let sender_current =
        read_file(&mut s_disk, &s_base.join(CURRENT_FILE)).expect("sender CURRENT");
    let sender_live = sender.meta.live_root_file().expect("sender live root");
    let sender_root_bytes =
        read_file(&mut s_disk, &s_base.join(&sender_live)).expect("sender root");
    let sender_gen = sender.meta.generation();

    // Receiver starts on its own fresh disk and domain name.
    let recv_disk = SimDisk::standalone(DiskConfig::default(), Seed(702));
    let (recv_dom, mut recv) = open_store(recv_disk, "receiver/g11", "receiver-domain-omega", 2);
    let mut receiver = SnapshotReceiver::new(group_id(s), 2, 2, 1, 0);
    for chunk in chunks {
        receiver
            .accept_chunk(chunk, &SharedCrash::none())
            .expect("accept chunk");
    }
    assert!(receiver.is_complete());

    let staged = receiver
        .stage_and_sync(&mut recv.meta, &SharedCrash::none())
        .expect("stage and sync");
    let installed = recv
        .meta
        .commit_snapshot_install(staged, &mut recv.wal, &recv.source, &SharedCrash::none())
        .expect("commit install");
    assert_eq!(installed.applied_cut, 4);
    assert_eq!(installed.conf_state, conf_state);

    // Verify receiver's root bytes, CURRENT bytes, generation number, and domain are strictly its own!
    let mut r_disk = recv_dom.disk();
    let r_base = r_disk.root();
    let recv_current = read_file(&mut r_disk, &r_base.join(CURRENT_FILE)).expect("recv CURRENT");
    let recv_live = recv.meta.live_root_file().expect("recv live root");
    let recv_root_bytes = read_file(&mut r_disk, &r_base.join(&recv_live)).expect("recv root");
    assert_ne!(
        recv_current, sender_current,
        "receiver CURRENT must never copy sender CURRENT"
    );
    assert_ne!(
        recv_root_bytes, sender_root_bytes,
        "receiver generation root bytes must never equal sender root bytes"
    );
    assert_ne!(
        recv.meta.generation(),
        sender_gen,
        "receiver allocates its own local generation number"
    );
    drop(r_disk);
    drop(installed);

    // Reopen receiver cleanly and verify the entire recovered tuple.
    {
        let Opened {
            meta,
            wal,
            source,
            view,
            serving,
            ..
        } = recv;
        let _ = meta.close();
        drop(wal);
        drop(source);
        drop(view);
        drop(serving);
    }
    let raw_recv_disk = recv_dom.into_disk().ok().expect("reclaim receiver disk");
    let (recv_dom2, reopened) =
        open_store(raw_recv_disk, "receiver/g11", "receiver-domain-omega", 3);
    assert_eq!(reopened.report.base_index, 4);
    assert_eq!(reopened.report.hard_state, hs);
    assert_eq!(reopened.report.conf_state, Some(conf_state));
    assert_eq!(reopened.applied, 4);
    assert!(reopened.deny.denies_project(t.org, t2.project));

    // Verify all sealed segment rows read back cleanly from receiver's own sealed files.
    let mut seg_rows = 0usize;
    let mut r2 = recv_dom2.disk();
    let r2_base = r2.root();
    for seg in &reopened.view.segments.segments {
        let bytes = read_file(&mut r2, &r2_base.join(&seg.path)).expect("read receiver seg");
        let (_, rows) = segment::decode(&bytes).expect("decode receiver seg");
        seg_rows += rows.len();
    }
    assert_eq!(seg_rows, 4, "all 4 records must survive snapshot install");
    drop(r2);
    let _ = reopened.meta.close();
    drop(reopened.wal);
    drop(reopened.source);
    drop(recv_dom2);
    drop(s_disk);
    let _ = sender.meta.close();
    drop(sender.wal);
    drop(sender.source);
    drop(sender_dom);
    assert_eq!(SNAPSHOT_INSTALL_POINTS.len(), 6);
}

// obligation: C05-5
#[test]
fn receipts_and_dedup_survive_an_install_and_a_retry_returns_the_original_receipt() {
    let s = slot(SLOT);
    let t = Tenant::new();

    let sender_disk = SimDisk::standalone(DiskConfig::default(), Seed(703));
    let (sender_dom, mut sender) = open_store(sender_disk, "sender/g11", "sender-dom", 1);
    let mut s_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &sender.proven,
    );

    let b1 = batch(
        &t,
        s,
        10,
        10,
        vec![log_record(&t, s, 0, 1000, b"payload-original")],
    );
    let out1 = append_and_apply(&mut sender, &mut s_core, 1, 1, encode_batch(&b1));
    let orig_receipt = match out1 {
        EntryOutcome::Admitted(r) => r,
        other => panic!("expected admitted, got {other:?}"),
    };
    assert_eq!(orig_receipt.dedup_until_ns, ADMITTED + DEDUP);
    sender.meta.cut(1).expect("cut 1");

    let conf = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    let hs = HardState {
        term: 1,
        vote: 1,
        commit: 1,
    };
    let pins = SnapshotPinTracker::new();
    let plan = sender
        .meta
        .capture_snapshot_pin(1, 1, hs, conf, pins)
        .expect("pin")
        .build_plan(1)
        .expect("plan");
    let chunks = plan.into_chunks(64 * 1024, 2).expect("chunks");

    // Install on receiver.
    let recv_disk = SimDisk::standalone(DiskConfig::default(), Seed(704));
    let (recv_dom, mut recv) = open_store(recv_disk, "recv/g11", "recv-dom", 2);
    let mut receiver = SnapshotReceiver::new(group_id(s), 2, 2, 1, 0);
    for c in chunks {
        receiver
            .accept_chunk(c, &SharedCrash::none())
            .expect("chunk");
    }
    let staged = receiver
        .stage_and_sync(&mut recv.meta, &SharedCrash::none())
        .expect("stage");
    let installed = recv
        .meta
        .commit_snapshot_install(staged, &mut recv.wal, &recv.source, &SharedCrash::none())
        .expect("install");

    // 1. Direct receipt lookup returns exact original receipt with all deadlines.
    let key = ReceiptKey::new(
        t.org,
        t.project,
        t.source,
        t.producer,
        s.get() as u8,
        b1.batch,
    )
    .expect("receipt key");
    let stored = recv
        .meta
        .lookup(&key)
        .expect("lookup")
        .expect("receipt present after install");
    assert_eq!(
        sp_storage::receipt::from_stored(b1.batch, &stored),
        orig_receipt
    );

    // 2. Retrying the identical batch after snapshot install returns the ORIGINAL receipt!
    let mut r_core = WalCore::new(
        CoreConfig {
            incarnation: 2,
            segment_bytes: 16 * 512,
        },
        &installed.proven,
    );
    let retry_out = append_and_apply(&mut recv, &mut r_core, 2, 1, encode_batch(&b1));
    match retry_out {
        EntryOutcome::Admitted(r) => {
            assert_eq!(
                r, orig_receipt,
                "retry after snapshot install must return exact original receipt (same cursor & deadlines)"
            );
        }
        other => panic!("expected Admitted(original receipt), got {other:?}"),
    }

    // 3. Same batch ID with changed content is rejected as Conflict!
    let changed = batch(
        &t,
        s,
        10,
        99,
        vec![log_record(&t, s, 0, 1000, b"payload-mutated")],
    );
    let conflict_out = append_and_apply(&mut recv, &mut r_core, 3, 1, encode_batch(&changed));
    match conflict_out {
        EntryOutcome::Rejected(cause) => {
            assert_eq!(cause, Cause::Conflict);
        }
        other => panic!("expected Conflict on changed content, got {other:?}"),
    }

    drop(installed);
    let _ = recv.meta.close();
    drop(recv.wal);
    drop(recv.source);
    drop(recv_dom);
    let _ = sender.meta.close();
    drop(sender.wal);
    drop(sender.source);
    drop(sender_dom);
}

// obligation: D7.1-28
#[test]
fn snapshot_derivation_pins_captured_cut_off_owner_releases_pins_on_failure_and_refuses_state_beyond_cut()
 {
    let s = slot(SLOT);
    let t = Tenant::new();

    let disk = SimDisk::standalone(DiskConfig::default(), Seed(705));
    let (dom, mut opened) = open_store(disk, "node/g11", "node-dom", 1);
    let mut wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &opened.proven,
    );

    // Apply entries 1..=3 and seal cut 3.
    for i in 1..=3u64 {
        let b = batch(
            &t,
            s,
            i,
            i,
            vec![log_record(
                &t,
                s,
                0,
                (i as i64) * 100,
                format!("row-{i}").as_bytes(),
            )],
        );
        append_and_apply(&mut opened, &mut wal_core, i, 1, encode_batch(&b));
    }
    opened.meta.cut(3).expect("cut 3");

    let conf = SnapshotConfState {
        voters: vec![1, 2, 3],
        ..SnapshotConfState::default()
    };
    let hs3 = HardState {
        term: 1,
        vote: 1,
        commit: 3,
    };

    // 1. Asking to capture a cut beyond current applied (4 > 3) MUST be refused!
    let pins = SnapshotPinTracker::new();
    let beyond = opened
        .meta
        .capture_snapshot_pin(4, 1, hs3, conf.clone(), pins.clone());
    assert!(
        matches!(beyond, Err(SnapshotBuildError::BeyondCapturedCut { .. })),
        "capturing beyond applied cut must be refused"
    );
    assert_eq!(pins.active_pins(), 0, "refused capture must leak zero pins");

    // 2. Capture pin briefly at applied cut 3.
    let captured = opened
        .meta
        .capture_snapshot_pin(3, 1, hs3, conf.clone(), pins.clone())
        .expect("capture at cut 3");
    assert_eq!(pins.active_pins(), 1);

    // 3. While the pin is held and BEFORE derivation runs, the owner continues accepting
    //    proposals, applies, cuts, and lookups without blocking!
    for i in 4..=6u64 {
        let b = batch(
            &t,
            s,
            i,
            i,
            vec![log_record(
                &t,
                s,
                0,
                (i as i64) * 100,
                format!("row-{i}").as_bytes(),
            )],
        );
        append_and_apply(&mut opened, &mut wal_core, i, 1, encode_batch(&b));
    }
    opened.meta.cut(6).expect("cut 6 while snapshot pinned");
    assert_eq!(opened.meta.applied(), 6);

    // 4. Derive off-owner: MUST contain ONLY state at <= cut 3 (3 receipts, NOT 4..=6)!
    let plan = captured.build_plan(42).expect("derive off-owner");
    assert_eq!(plan.transfer_id.cut, 3);
    assert_eq!(
        plan.manifest.receipts.as_ref().expect("receipts").len(),
        3,
        "derived snapshot must not leak post-cut state"
    );
    assert!(
        plan.manifest
            .receipts
            .as_ref()
            .unwrap()
            .iter()
            .all(|(_, r)| r.cursor.index <= 3),
        "every receipt in derived snapshot must be <= captured cut"
    );
    assert_eq!(
        pins.active_pins(),
        1,
        "plan keeps files pinned until closed"
    );

    // 5. Dropping/cancelling the plan releases the pin cleanly and prior state stays usable!
    drop(plan);
    assert_eq!(pins.active_pins(), 0, "pin must be released on drop/cancel");

    // 6. Failure path: capture a pin, abort/fail before completion, verify pin released & store usable.
    let captured2 = opened
        .meta
        .capture_snapshot_pin(
            6,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 6,
            },
            conf,
            pins.clone(),
        )
        .expect("capture 2");
    assert_eq!(pins.active_pins(), 1);
    let fail_res = captured2.build_plan_with_fault(43, true);
    assert!(fail_res.is_err(), "injected build failure must error");
    assert_eq!(
        pins.active_pins(),
        0,
        "pin must be released immediately on failure"
    );

    // Owner store remains completely usable after failed derivation!
    let b7 = batch(&t, s, 7, 7, vec![log_record(&t, s, 0, 700, b"row-7")]);
    let out7 = append_and_apply(&mut opened, &mut wal_core, 7, 1, encode_batch(&b7));
    assert!(matches!(out7, EntryOutcome::Admitted(_)));
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(opened.source);
    drop(dom);
}

fn close_opened(opened: Opened<SimDisk>) {
    let Opened {
        meta,
        wal,
        source,
        view,
        serving,
        ..
    } = opened;
    let _ = meta.close();
    drop(wal);
    drop(source);
    drop(view);
    drop(serving);
}

// obligation: C05-5
#[test]
fn snapshot_install_hardening_rejects_malformed_manifests_overlapping_chunks_and_commit_beyond_cut()
{
    let s = slot(SLOT);
    let t = Tenant::new();

    // 1. Build a valid baseline snapshot from sender at cut 2, with Raft commit AHEAD of applied
    //    cut (commit = 5 > cut = 2) to prove sender clamps commit to cut so reopen never hits
    //    `CommitBeyondLog`!
    let s_disk = SimDisk::standalone(DiskConfig::default(), Seed(801));
    let (s_dom, mut sender) = open_store(s_disk, "sender/g11", "sender-hard", 1);
    let mut s_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &sender.proven,
    );
    let b1 = batch(&t, s, 1, 1, vec![log_record(&t, s, 0, 100, b"hard-row-1")]);
    let b2 = batch(&t, s, 2, 2, vec![log_record(&t, s, 1, 200, b"hard-row-2")]);
    append_and_apply(&mut sender, &mut s_core, 1, 1, encode_batch(&b1));
    append_and_apply(&mut sender, &mut s_core, 2, 1, encode_batch(&b2));
    sender.meta.cut(2).expect("cut 2");

    let conf = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    let pins = SnapshotPinTracker::new();
    let plan = sender
        .meta
        .capture_snapshot_pin(
            2,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 5, // Raft commit > applied cut!
            },
            conf.clone(),
            pins.clone(),
        )
        .expect("capture pin with commit > cut")
        .build_plan(10)
        .expect("build plan");
    assert_eq!(
        plan.manifest.hard_state.commit, 2,
        "sender must clamp snapshot hard_state.commit to cut"
    );

    // 2. Duplicate member IDs in SPCS must be refused by SnapshotConfState::decode!
    let dup_conf = SnapshotConfState {
        voters: vec![1, 2, 2],
        ..SnapshotConfState::default()
    };
    assert!(
        SnapshotConfState::decode(&dup_conf.encode()).is_err(),
        "duplicate voter IDs in SPCS must be rejected"
    );

    // 3. Zero transfer_id or target_incarnation in SPSC must be refused by SnapshotChunk::decode!
    let valid_chunks = plan.into_chunks(128, 2).expect("chunks");
    assert!(valid_chunks.len() >= 2);
    let mut zero_id_ch = valid_chunks[0].clone();
    zero_id_ch.transfer_id.id = 0;
    assert!(
        SnapshotChunk::decode(&zero_id_ch.encode()).is_err(),
        "zero transfer_id must fail SPSC decode"
    );
    let mut zero_inc_ch = valid_chunks[0].clone();
    zero_inc_ch.target_incarnation = 0;
    assert!(
        SnapshotChunk::decode(&zero_inc_ch.encode()).is_err(),
        "zero target_incarnation must fail SPSC decode"
    );

    // 4. Duplicate receipt keys in SPSM manifest must be refused by decode_raw (never bricking
    //    the receiver on reopen)!
    let mut dup_manifest = plan.manifest.clone();
    if let Some(rcpts) = dup_manifest.receipts.as_mut() {
        rcpts.push(rcpts[0]);
    }
    let dup_bytes = dup_manifest.encode_raw();
    assert!(
        matches!(
            SnapshotManifestPayload::decode_raw(&dup_bytes),
            Err(SnapshotInstallError::Corrupt(_))
        ),
        "duplicate receipt keys in SPSM must be refused at decode"
    );

    // Helper: stage a custom manifest + segment chunks on a fresh receiver and return the error.
    let try_stage = |manifest: SnapshotManifestPayload,
                     seg_chunks: Vec<(u32, u64, Vec<u8>)>,
                     seed: u64|
     -> Result<(), SnapshotInstallError> {
        let m_bytes = manifest.encode_raw();
        let digest = sha256(&m_bytes);
        let total = 1 + seg_chunks.len() as u32;
        let tid = sp_storage::snapshot_install::SnapshotTransferId {
            group: group_id(s),
            cut: 2,
            term: 1,
            digest,
            id: 1,
        };
        let mut chunks = Vec::with_capacity(total as usize);
        chunks.push(SnapshotChunk {
            transfer_id: tid,
            target_incarnation: 2,
            chunk_index: 0,
            total_chunks: total,
            kind: SnapshotChunkKind::Manifest,
            payload: m_bytes,
        });
        for (idx, (seg_idx, off, payload)) in seg_chunks.into_iter().enumerate() {
            chunks.push(SnapshotChunk {
                transfer_id: tid,
                target_incarnation: 2,
                chunk_index: 1 + idx as u32,
                total_chunks: total,
                kind: SnapshotChunkKind::SegmentData {
                    segment_index: seg_idx,
                    offset: off,
                },
                payload,
            });
        }
        let rd = SimDisk::standalone(DiskConfig::default(), Seed(seed));
        let (rdom, mut ropen) = open_store(rd, "recv/g11", "recv-hard", 2);
        let mut recv = SnapshotReceiver::new(group_id(s), 2, 2, 1, 0);
        for ch in chunks {
            recv.accept_chunk(ch, &SharedCrash::none())?;
        }
        let res = recv.stage_and_sync(&mut ropen.meta, &SharedCrash::none());
        let out = res.map(|staged| ropen.meta.abort_snapshot_install(staged));
        close_opened(ropen);
        drop(rdom);
        out
    };

    // 5. Forged huge segment length (`u64::MAX`) must fail cleanly with Corrupt (ZERO OOM!).
    let mut huge_manifest = plan.manifest.clone();
    huge_manifest.segments[0].len = u64::MAX;
    assert!(
        matches!(
            try_stage(huge_manifest, vec![(0, 0, vec![0u8; 16])], 811),
            Err(SnapshotInstallError::Corrupt(_))
        ),
        "forged u64::MAX segment length must be refused without OOM"
    );

    // 6. Overlapping segment chunks (`[0..half]` twice, leaving `[half..len]` uncovered) must fail!
    let seg_bytes = &plan.segments[0].bytes;
    let half = seg_bytes.len() / 2;
    let rest = seg_bytes.len() - half;
    assert!(
        matches!(
            try_stage(
                plan.manifest.clone(),
                vec![
                    (0, 0, seg_bytes[..half].to_vec()),
                    (0, 0, seg_bytes[..rest].to_vec()),
                ],
                812,
            ),
            Err(SnapshotInstallError::Corrupt(_))
        ),
        "overlapping segment chunks must be refused"
    );

    // 7. Mismatched descriptor metadata (`rows` disagrees with decoded segment header) must fail!
    let mut bad_desc = plan.manifest.clone();
    bad_desc.segments[0].rows += 1;
    assert!(
        matches!(
            try_stage(bad_desc, vec![(0, 0, seg_bytes.clone())], 813),
            Err(SnapshotInstallError::Corrupt(_))
        ),
        "mismatched segment descriptor metadata must be refused"
    );

    // 8. Forged `manifest.hard_state.commit > cut` must fail with `BeyondCut`!
    let mut bad_commit = plan.manifest.clone();
    bad_commit.hard_state.commit = 99;
    assert!(
        matches!(
            try_stage(bad_commit, vec![(0, 0, seg_bytes.clone())], 814),
            Err(SnapshotInstallError::BeyondCut { cut: 2, found: 99 })
        ),
        "manifest hard_state.commit > cut must be refused as BeyondCut"
    );

    // 9. Higher-term leader with reset sender-local `transfer_id = 1` cleanly supersedes a
    //    lower-term incomplete transfer with `transfer_id = 10`, AND delayed duplicate of a
    //    completed transfer is dropped as `StaleTransfer`, AND installed clamped-commit snapshot
    //    reopens cleanly without `CommitBeyondLog`!
    let rd = SimDisk::standalone(DiskConfig::default(), Seed(820));
    let (rdom, mut ropen) = open_store(rd, "recv/g11", "recv-hard", 2);
    let mut recv = SnapshotReceiver::new(group_id(s), 2, 2, 1, 0);
    // Partial chunk from term 1, id 10.
    recv.accept_chunk(valid_chunks[0].clone(), &SharedCrash::none())
        .expect("accept term-1 id-10 chunk 0");
    // New leader in term 2 starts fresh with transfer_id = 1 (< 10!).
    let mut term2_chunks = valid_chunks.clone();
    for ch in &mut term2_chunks {
        ch.transfer_id.term = 2;
        ch.transfer_id.id = 1;
    }
    for ch in &term2_chunks {
        recv.accept_chunk(ch.clone(), &SharedCrash::none())
            .expect("higher-term id=1 must supersede lower-term id=10");
    }
    let staged = recv
        .stage_and_sync(&mut ropen.meta, &SharedCrash::none())
        .expect("stage higher-term transfer");
    // Term advanced from manifest.hard_state.term (1) to 2 -> vote must be cleared to 0!
    assert_eq!(staged.hard_state.term, 2);
    assert_eq!(staged.hard_state.vote, 0);
    assert_eq!(staged.hard_state.commit, 2);
    // Delayed duplicate chunk of the already-staged transfer `(term=2, id=1)` must be dropped!
    assert_eq!(
        recv.accept_chunk(term2_chunks[0].clone(), &SharedCrash::none()),
        Err(SnapshotInstallError::StaleTransfer)
    );
    let installed = ropen
        .meta
        .commit_snapshot_install(staged, &mut ropen.wal, &ropen.source, &SharedCrash::none())
        .expect("commit snapshot");
    drop(installed);
    close_opened(ropen);
    let raw_rd = rdom.into_disk().ok().expect("reclaim disk");
    let (rdom2, reopened) = open_store(raw_rd, "recv/g11", "recv-hard", 3);
    assert_eq!(reopened.applied, 2);
    assert_eq!(reopened.report.base_index, 2);
    assert_eq!(reopened.report.hard_state.commit, 2);
    assert_eq!(reopened.report.hard_state.term, 2);
    assert_eq!(reopened.report.hard_state.vote, 0);
    close_opened(reopened);
    drop(rdom2);
    drop(plan);
    assert_eq!(pins.active_pins(), 0);
    close_opened(sender);
    drop(s_dom);
}

// obligation: C05-5, D7.1-28
#[test]
fn post_snapshot_install_erasure_reclaim_repeated_install_and_meta_rebuild_preserve_tuple() {
    let s = slot(SLOT);
    let t1 = Tenant::new();
    let t2 = Tenant {
        project: Id::from_bytes([33u8; 16]).expect("proj2"),
        ..t1
    };

    // 1. Sender builds 2 projects at cut 2, pins cut 2, then runs physical erasure + reclaim
    //    while the pin is STILL active -> `SnapshotPinTracker` (EraseGuard) MUST hold the pinned
    //    `.seg` file so off-owner `build_plan` succeeds, then reclaim deletes it once dropped!
    let s_disk = SimDisk::standalone(DiskConfig::default(), Seed(830));
    let (s_dom, mut sender) = open_store(s_disk, "sender/g11", "sender-life", 1);
    let mut s_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &sender.proven,
    );
    let b1 = batch(&t1, s, 1, 1, vec![log_record(&t1, s, 0, 100, b"keep-p1")]);
    let b2 = batch(&t2, s, 2, 2, vec![log_record(&t2, s, 0, 200, b"erase-p2")]);
    append_and_apply(&mut sender, &mut s_core, 1, 1, encode_batch(&b1));
    append_and_apply(&mut sender, &mut s_core, 2, 1, encode_batch(&b2));
    let cut_done = sender.meta.cut(2).expect("cut 2").expect("cut done");
    let sender_segs = sp_storage::segment::SegmentSet {
        segments: cut_done.segments,
    };

    let conf1 = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    let pins = SnapshotPinTracker::new();
    // Capturing a historical cut < self.applied MUST be refused immediately with 0 leaked pins.
    assert!(matches!(
        sender.meta.capture_snapshot_pin(
            1,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 1,
            },
            conf1.clone(),
            pins.clone(),
        ),
        Err(SnapshotBuildError::BeyondCapturedCut {
            captured: 1,
            found: 2
        })
    ));
    assert_eq!(pins.active_pins(), 0);

    // Pin cut 2 and derive plan 1 off-owner; the active `PinnedSnapshotPlan` keeps the pinned
    // `.seg` files held through `SnapshotPinTracker` (`EraseGuard`) during erasure reclamation
    // until the transfer finishes/drops!
    let captured = sender
        .meta
        .capture_snapshot_pin(
            2,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 2,
            },
            conf1.clone(),
            pins.clone(),
        )
        .expect("capture cut 2");
    assert_eq!(pins.active_pins(), 1);
    let plan1 = captured.build_plan(1).expect("build plan 1");
    let chunks1 = plan1.into_chunks(256, 2).expect("chunks 1");
    assert_eq!(pins.active_pins(), 1);

    // Also capture a second unfinished pin to verify that if an erasure closes the superseded
    // MetaStore before derivation finishes, `build_plan` fails cleanly and releases its pin.
    let unfinished = sender
        .meta
        .capture_snapshot_pin(
            2,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 2,
            },
            conf1.clone(),
            pins.clone(),
        )
        .expect("capture unfinished");
    assert_eq!(pins.active_pins(), 2);

    let erase_pred = ErasePredicate::from_mode(&ErasureModePredicate::RetireProject {
        org: t1.org,
        project: t2.project,
    })
    .expect("retire project predicate");
    let erased_sender = sender
        .meta
        .erase(
            &mut sender.wal,
            &sender.source,
            &sender_segs,
            HardState {
                term: 1,
                vote: 1,
                commit: 2,
            },
            2,
            &erase_pred,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .expect("sender erase while pinned");
    assert_eq!(erased_sender.erased.rows_erased, 1);

    // Unfinished pre-erasure capture fails cleanly with Closing and releases its pin immediately!
    assert!(
        unfinished.build_plan(99).is_err(),
        "pre-erasure unfinished capture must fail cleanly once erasure closes old MetaStore"
    );
    assert_eq!(
        pins.active_pins(),
        1,
        "failed pre-erasure derivation must release its pin immediately"
    );

    let reclaimed_while_pinned = sender
        .meta
        .reclaim(s, &BTreeSet::new(), &pins)
        .expect("reclaim while pinned");
    assert!(
        reclaimed_while_pinned.held.iter().any(|f| f
            .held
            .contains(&HeldReason::Guard("snapshot-pin".to_owned()))),
        "SnapshotPinTracker as EraseGuard must hold pinned superseded .seg files"
    );

    drop(plan1);
    assert_eq!(pins.active_pins(), 0);
    // Once pin drops, reclaim removes the previously held file cleanly.
    let reclaimed_after = sender
        .meta
        .reclaim(s, &BTreeSet::new(), &pins)
        .expect("reclaim after unpin");
    assert!(reclaimed_after.held.is_empty());
    assert!(!reclaimed_after.removed.is_empty());

    // 2. Receiver accumulates > MAX_MANIFEST_SEGMENTS/2 cuts (65 cuts!), then installs snapshot 1
    //    -> MUST succeed via R-24 forced manifest merges (never ManifestFull!).
    let r_disk = SimDisk::standalone(DiskConfig::default(), Seed(831));
    let (r_dom, mut recv_open) = open_store(r_disk, "recv/g11", "recv-life", 2);
    let mut r_core = WalCore::new(
        CoreConfig {
            incarnation: 2,
            segment_bytes: 16 * 512,
        },
        &recv_open.proven,
    );
    // Build enough cuts to force manifest merges before installing snapshot 1.
    let cut_count = (MAX_MANIFEST_SEGMENTS as u64) + 2;
    let mut b_idx = 0u64;
    for i in 1..=cut_count {
        b_idx = i;
        let b = batch(&t1, s, 500 + i, 500 + i, vec![]);
        append_and_apply(&mut recv_open, &mut r_core, i, 1, encode_batch(&b));
        recv_open.meta.cut(i).expect("receiver pre-cut");
    }
    // Build a snapshot at cut = b_idx + 2 so cut > receiver commit.
    let s_disk2 = SimDisk::standalone(DiskConfig::default(), Seed(832));
    let (s_dom2, mut sender2) = open_store(s_disk2, "sender2/g11", "sender2-life", 1);
    let mut s_core2 = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &sender2.proven,
    );
    for i in 1..=(b_idx + 1) {
        let tenant = if i == b_idx + 1 { &t2 } else { &t1 };
        let b = batch(
            tenant,
            s,
            i,
            i,
            vec![log_record(tenant, s, 0, (i as i64) * 10, b"row")],
        );
        append_and_apply(&mut sender2, &mut s_core2, i, 1, encode_batch(&b));
    }
    let snap1_cut = b_idx + 1;
    sender2.meta.cut(snap1_cut).expect("sender2 cut");
    let plan_big = sender2
        .meta
        .capture_snapshot_pin(
            snap1_cut,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: snap1_cut,
            },
            conf1.clone(),
            pins.clone(),
        )
        .expect("pin big")
        .build_plan(2)
        .expect("plan big");
    let chunks_big = plan_big.into_chunks(4096, 2).expect("chunks big");

    let mut receiver = SnapshotReceiver::new(group_id(s), 2, 2, 1, b_idx);
    for ch in chunks_big {
        receiver
            .accept_chunk(ch, &SharedCrash::none())
            .expect("accept big");
    }
    let staged1 = receiver
        .stage_and_sync(&mut recv_open.meta, &SharedCrash::none())
        .expect("stage over full manifest must merge and succeed");
    let inst1 = recv_open
        .meta
        .commit_snapshot_install(
            staged1,
            &mut recv_open.wal,
            &recv_open.source,
            &SharedCrash::none(),
        )
        .expect("commit snap 1");
    assert_eq!(inst1.applied_cut, snap1_cut);
    let segs1 = inst1.segments.clone();
    drop(inst1);

    // 3. Run MetaSide::erase + reclaim immediately AFTER commit_snapshot_install!
    let erased_recv = recv_open
        .meta
        .erase(
            &mut recv_open.wal,
            &recv_open.source,
            &segs1,
            HardState {
                term: 1,
                vote: 1,
                commit: snap1_cut,
            },
            snap1_cut,
            &erase_pred,
            &|| Ok(()),
            &|_| Ok(()),
        )
        .expect("erase after snapshot install");
    assert_eq!(erased_recv.erased.rows_erased, 1);
    drop(erased_recv);
    let rec1 = recv_open
        .meta
        .reclaim(s, &BTreeSet::new(), &NoGuard)
        .expect("reclaim after post-install erase");
    assert!(rec1.held.is_empty());
    let live_fg = recv_open.meta.wal_generation();
    close_opened(recv_open);

    // 4. Corrupt `meta-<live_fg>/meta.redb` on disk and reopen -> R-22 MUST rebuild cleanly from
    //    `snapshot.spsn` AND preserve `conf_state.spcs` across both snapshot install & erasure!
    let mut raw_r = r_dom.into_disk().ok().expect("reclaim recv disk");
    let meta_path = Path::new("recv/g11")
        .join(format!("meta-{live_fg}"))
        .join("meta.redb");
    let f = raw_r.open(&meta_path).expect("open meta.redb");
    raw_r
        .write_all_at(f, 0, &[0xDE; 512])
        .expect("corrupt meta");
    raw_r.sync_data(f).expect("sync corrupt meta");
    let (r_dom2, mut reopened) = open_store(raw_r, "recv/g11", "recv-life", 3);
    assert!(
        reopened.report.meta_rebuilt && reopened.report.meta_from_snapshot,
        "damaged meta.redb after snapshot install + erase must rebuild from snapshot.spsn"
    );
    assert_eq!(reopened.report.conf_state, Some(conf1));
    assert_eq!(reopened.applied, snap1_cut);

    // 5. Repeated snapshot install (#2) with updated ConfState on top of the erased+reopened store!
    let b_next = batch(
        &t1,
        s,
        snap1_cut + 1,
        snap1_cut + 1,
        vec![log_record(&t1, s, 0, 999_999, b"snap2-row")],
    );
    let snap2_cut = snap1_cut + 1;
    append_and_apply(
        &mut sender2,
        &mut s_core2,
        snap2_cut,
        2,
        encode_batch(&b_next),
    );
    sender2.meta.cut(snap2_cut).expect("sender2 cut 2");
    let conf2 = SnapshotConfState {
        voters: vec![1, 2, 3],
        learners: vec![4],
        ..SnapshotConfState::default()
    };
    let plan2 = sender2
        .meta
        .capture_snapshot_pin(
            snap2_cut,
            2,
            HardState {
                term: 2,
                vote: 0,
                commit: snap2_cut,
            },
            conf2.clone(),
            pins.clone(),
        )
        .expect("pin 2")
        .build_plan(3)
        .expect("plan 2");
    let chunks2 = plan2.into_chunks(4096, 3).expect("chunks 2");
    let mut recv2 = SnapshotReceiver::new(group_id(s), 2, 3, 2, snap1_cut);
    for ch in chunks2 {
        recv2
            .accept_chunk(ch, &SharedCrash::none())
            .expect("accept snap 2");
    }
    let staged2 = recv2
        .stage_and_sync(&mut reopened.meta, &SharedCrash::none())
        .expect("stage snap 2");
    let inst2 = reopened
        .meta
        .commit_snapshot_install(
            staged2,
            &mut reopened.wal,
            &reopened.source,
            &SharedCrash::none(),
        )
        .expect("commit snap 2");
    assert_eq!(inst2.file_generation, live_fg + 1);
    assert_eq!(inst2.conf_state, conf2);
    drop(inst2);
    let rec2 = reopened
        .meta
        .reclaim(s, &BTreeSet::new(), &NoGuard)
        .expect("reclaim snap 1 files");
    assert!(rec2.held.is_empty());
    close_opened(reopened);
    let raw_r2 = r_dom2.into_disk().ok().expect("reclaim r2");
    let (r_dom3, reopened3) = open_store(raw_r2, "recv/g11", "recv-life", 4);
    assert_eq!(reopened3.applied, snap2_cut);
    assert_eq!(reopened3.report.conf_state, Some(conf2));

    let _ = chunks1;
    drop(plan_big);
    drop(plan2);
    assert_eq!(pins.active_pins(), 0);
    close_opened(reopened3);
    drop(r_dom3);
    close_opened(sender2);
    drop(s_dom2);
    drop(erased_sender);
    close_opened(sender);
    drop(s_dom);
}

#[test]
fn a_snapshot_with_mismatched_manifest_digest_is_refused() {
    let s = slot(SLOT);
    let t = Tenant::new();

    let sender_disk = SimDisk::standalone(DiskConfig::default(), Seed(741));
    let (sender_dom, mut sender) = open_store(sender_disk, "sender/g11", "sender-digest", 1);
    let mut sender_wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &sender.proven,
    );
    let hs = HardState {
        term: 2,
        vote: 1,
        commit: 2,
    };
    for i in 1..=2u64 {
        let b = batch(
            &t,
            s,
            i,
            i,
            vec![log_record(
                &t,
                s,
                i as usize,
                1_000 + i as i64,
                b"digest-body",
            )],
        );
        append_and_apply(&mut sender, &mut sender_wal_core, i, 2, encode_batch(&b));
    }
    let conf_state = SnapshotConfState {
        voters: vec![1, 2, 3],
        learners: vec![],
        voters_outgoing: vec![],
        learners_next: vec![],
        auto_leave: false,
    };
    let pins = SnapshotPinTracker::new();
    let captured = sender
        .meta
        .capture_snapshot_pin(2, 2, hs, conf_state, pins)
        .expect("capture pin");
    let plan = captured.build_plan(1).expect("build plan");
    let mut chunks = plan.into_chunks(65536, 7).expect("chunk");
    // Flip a byte in `transfer_id.digest` across all chunks while keeping every chunk CRC intact:
    // the manifest decodes cleanly, so only the manifest-digest verification rejects it!
    for ch in &mut chunks {
        ch.transfer_id.digest[0] ^= 0xFF;
    }

    let recv_disk = SimDisk::standalone(DiskConfig::default(), Seed(742));
    let (recv_dom, mut recv) = open_store(recv_disk, "recv/g11", "recv-digest", 7);
    let mut receiver = SnapshotReceiver::new(group_id(s), 2, 7, 2, 0);
    for ch in chunks {
        let wire = ch.encode();
        let decoded = SnapshotChunk::decode(&wire).expect("valid chunk wire");
        receiver
            .accept_chunk(decoded, &SharedCrash::none())
            .expect("accept chunk");
    }
    assert!(receiver.is_complete());
    let err = receiver
        .stage_and_sync(&mut recv.meta, &SharedCrash::none())
        .err()
        .expect("mismatched manifest digest MUST be refused");
    assert!(
        matches!(err, SnapshotInstallError::DigestMismatch),
        "expected DigestMismatch, got {err:?}"
    );

    close_opened(recv);
    drop(recv_dom);
    close_opened(sender);
    drop(sender_dom);
}
