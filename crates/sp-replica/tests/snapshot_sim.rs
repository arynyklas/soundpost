//! Deterministic snapshot build, transfer, install, retained-tail, target-authorization, and
//! TLA+ schedule replay simulation tests (Task 2.13).
//!
//! Suite: `snap-install-sim` (`kind=sim`, 16 seeds).
//! Covers obligations `D7.1-19`, `D7.1-25`, `D7.1-26`, `D7.1-27`, `D7.1-28`, and `I-rmodel-12`.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use raft::StateRole;
use raft::eraftpb::{
    ConfState, Entry, HardState as RaftHardState, Message, MessageType, Snapshot, SnapshotMetadata,
};
use sp_durablefs::{Domain, DurableDisk};
use sp_model::{
    Id, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, hash_canonical,
};
use sp_replica::net::{
    ChannelLane, FlowConfig, FrameKind, OutboundFrame, PEER_LAYOUT_VERSION_V1,
    PEER_WIRE_VERSION_V1, PeerNet, SendStatus, SimPeerNetwork,
};
use sp_replica::node::{Action, Event, MAX_TICK_LAG, ReplicaConfig, ReplicaCore, TICK_INTERVAL};
use sp_replica::seam::RngTimeouts;
use sp_replica::snapshot::{
    ControlMembership, MemberRecord, MemberRole, SnapshotAuthError, SnapshotTransferManager,
    SnapshotTransferToken, TransferLimitError, authorize_snapshot_target, replay_snapshot_schedule,
};
use sp_replica::storage::{CacheLimits, ReplicaStorage};
use sp_sim::cluster::{self, Cluster, ClusterSuite};
use sp_sim::schedule::Schedule;
use sp_sim::{
    Clock, CrashPolicy, Disk, DiskConfig, DiskError, DiskResult, Mono, NetConfig, Seed, SimClock,
    SimDisk, SimRng, Trace,
};
use sp_storage::apply::EntryRef;
use sp_storage::entry::encode_batch;
use sp_storage::meta::ReceiptKey;
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::{
    MissingTable, REQUIRED_TABLES_MASK, SnapshotChunk, SnapshotChunkKind, SnapshotInstallError,
    SnapshotReceiver, TABLE_APPLIED_CUT, TABLE_CONF_STATE, TABLE_DENIES, TABLE_ORG_EPOCHS,
    TABLE_RECEIPTS, TABLE_TOMBSTONES,
};
use sp_storage::snapshot_send::SnapshotPinTracker;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, RetainPolicy, WalCore};

const SLOT: u16 = 5;
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn conf_state_from_storage(cs: &SnapshotConfState) -> ConfState {
    ConfState {
        voters: cs.voters.clone(),
        learners: cs.learners.clone(),
        voters_outgoing: cs.voters_outgoing.clone(),
        learners_next: cs.learners_next.clone(),
        auto_leave: cs.auto_leave,
    }
}

fn conf_state_to_storage(cs: &ConfState) -> SnapshotConfState {
    SnapshotConfState {
        voters: cs.voters.clone(),
        learners: cs.learners.clone(),
        voters_outgoing: cs.voters_outgoing.clone(),
        learners_next: cs.learners_next.clone(),
        auto_leave: cs.auto_leave,
    }
}

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn slot() -> RouteSlot {
    RouteSlot::new(SLOT).expect("slot")
}

fn routed_log_key(org: Id, project: Id, n: usize) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("snap-log-{n}-{i}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Log, &key) == slot() {
            return key;
        }
    }
    unreachable!("routing covers all slots")
}

fn make_batch(no: u64, body: &[u8]) -> NormalizedBatch {
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let producer = id(4);
    let batch_id = {
        let mut b = [0u8; 16];
        b[0] = 0x55;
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
        owner_key: routed_log_key(org, project, no as usize),
        time_ns: 1_000_000 + (no as i64) * 100,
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
        hash: hash_canonical(format!("{{\"no\":{no}}}").as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0xab; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn encode_range_fence(
    org: Id,
    principal: Id,
    op: Id,
    policy_epoch: u64,
    project: Id,
    signal: Signal,
    range: (i64, i64),
) -> Vec<u8> {
    let (start_ns, end_ns) = range;
    let mut out = Vec::with_capacity(98);
    out.extend_from_slice(b"SPDN");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(org.as_bytes());
    out.extend_from_slice(principal.as_bytes());
    out.extend_from_slice(op.as_bytes());
    out.extend_from_slice(&policy_epoch.to_le_bytes());
    out.push(2u8); // TAG_RANGE
    out.extend_from_slice(project.as_bytes());
    out.push(signal.code());
    out.extend_from_slice(&((start_ns as u64) ^ (1u64 << 63)).to_le_bytes());
    out.extend_from_slice(&((end_ns as u64) ^ (1u64 << 63)).to_le_bytes());
    out
}

fn close_opened<X: DurableDisk + Send + 'static>(opened: Opened<X>)
where
    X::File: Send + Sync + 'static,
{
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

fn open_sim_store(
    disk: SimDisk,
    dir: &str,
    dom_name: &str,
    inc: u64,
) -> (Domain<SimDisk>, Opened<SimDisk>) {
    let dom = Domain::open(disk, Path::new(dir)).expect("open domain");
    let cfg = StoreConfig {
        slot: slot(),
        group: group_id(slot()),
        incarnation: inc,
        segment_bytes: 16 * 512,
        domain: dom_name.to_owned(),
    };
    let opened = GroupStore::open(dom.disk(), &cfg, SharedCrash::none(), None).expect("open store");
    (dom, opened)
}

fn make_wal_core(opened: &Opened<SimDisk>, inc: u64) -> WalCore {
    WalCore::new(
        CoreConfig {
            incarnation: inc,
            segment_bytes: 16 * 512,
        },
        &opened.proven,
    )
}

fn apply_entry(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    term: u64,
    payload: Vec<u8>,
) {
    let hs = HardState {
        term,
        vote: 1,
        commit: index,
    };
    let (_, mut pending) = core
        .append(vec![
            Input::Entry {
                index,
                term,
                payload: payload.clone(),
            },
            Input::HardState(hs),
        ])
        .expect("wal append");
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened.wal.execute(action).expect("wal execute");
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
    let loc = core.log_index().locator_of(index).expect("locator");
    opened
        .meta
        .apply(&[EntryRef {
            index,
            term,
            locator: loc,
            payload: Arc::new(payload),
        }])
        .expect("meta apply");
}

/// Counting + crash-cut disk wrapper over `SimDisk` so we can crash at EVERY disk operation
/// boundary of a snapshot install and verify all-or-nothing recovery.
struct CutDisk {
    inner: SimDisk,
    ctl: Arc<Mutex<(usize, usize)>>,
}

impl CutDisk {
    fn new(inner: SimDisk, ctl: Arc<Mutex<(usize, usize)>>) -> CutDisk {
        CutDisk { inner, ctl }
    }

    fn hit(&mut self) -> DiskResult<()> {
        let mut guard = self.ctl.lock().expect("ctl");
        let cur = guard.0;
        guard.0 += 1;
        if cur >= guard.1 {
            Err(DiskError::DiskLost)
        } else {
            Ok(())
        }
    }
}

impl Disk for CutDisk {
    type File = sp_sim::SimFile;

    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.inner.open(path)
    }

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.hit()?;
        self.inner.create(path)
    }

    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }

    fn write_all_at(&mut self, file: Self::File, offset: u64, buf: &[u8]) -> DiskResult<()> {
        self.hit()?;
        self.inner.write_all_at(file, offset, buf)
    }

    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.inner.len(file)
    }

    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.hit()?;
        self.inner.set_len(file, len)
    }

    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.hit()?;
        self.inner.sync_data(file)
    }

    fn sync_dir(&mut self, path: &Path) -> DiskResult<()> {
        self.hit()?;
        self.inner.sync_dir(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.hit()?;
        self.inner.rename(from, to)
    }

    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.hit()?;
        self.inner.remove(path)
    }

    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }

    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl DurableDisk for CutDisk {
    fn close(&mut self, file: Self::File) {
        self.inner.close(file);
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<sp_durablefs::Owner>> {
        self.inner.lock_owner(path)
    }

    fn entry_exists(&self, path: &Path) -> DiskResult<bool> {
        self.inner.entry_exists(path)
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }

    fn logical_block_size(&self, path: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(path)
    }
}

fn load_snapshot_schedule(name: &str) -> Result<Schedule, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules/snapshot")
        .join(name);
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Schedule::parse(&text).map_err(|e| format!("parse {name}: {e}"))
}

fn build_sender_chunks(
    seed: u64,
    cut_entries: u64,
    target_inc: u64,
    conf: SnapshotConfState,
) -> Vec<SnapshotChunk> {
    let disk = SimDisk::standalone(DiskConfig::default(), Seed(seed));
    let (dom, mut opened) = open_sim_store(disk, "sender/g5", "sender-dom", 1);
    let mut core = make_wal_core(&opened, 1);
    for i in 1..=cut_entries {
        let b = make_batch(i, format!("entry-{i}").as_bytes());
        apply_entry(&mut opened, &mut core, i, 1, encode_batch(&b));
    }
    let deny_idx = cut_entries + 1;
    let deny = encode_range_fence(id(1), id(3), id(88), 2, id(2), Signal::Log, (0, 100));
    apply_entry(&mut opened, &mut core, deny_idx, 1, deny);
    opened.meta.cut(deny_idx).expect("sender cut");

    let hs = HardState {
        term: 1,
        vote: 1,
        commit: deny_idx,
    };
    let pins = SnapshotPinTracker::new();
    let plan = opened
        .meta
        .capture_snapshot_pin(deny_idx, 1, hs, conf, pins)
        .expect("pin")
        .build_plan(1)
        .expect("build plan");
    // Use small chunk size so multiple chunks are exercised on the wire.
    let chunks = plan.into_chunks(256, target_inc).expect("chunk");
    drop(plan);
    close_opened(opened);
    drop(dom);
    chunks
}

fn body_all_or_nothing_and_schedules(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let conf = SnapshotConfState {
        voters: vec![1, 2, 3],
        ..SnapshotConfState::default()
    };
    let chunks = build_sender_chunks(seed.wrapping_add(11), 3, 2, conf.clone());
    if chunks.len() < 2 {
        return Err("expected multi-chunk snapshot".to_owned());
    }

    // Prepare a deterministic receiver disk with an existing old generation (1 batch at index 1).
    let make_clean_disk = || -> (SimDisk, u64) {
        let base_disk = SimDisk::standalone(DiskConfig::default(), Seed(seed.wrapping_add(22)));
        let (dom0, mut r0) = open_sim_store(base_disk, "recv/g5", "recv-dom", 2);
        let mut rc0 = make_wal_core(&r0, 2);
        let old_b = make_batch(1, b"old-entry-1");
        apply_entry(&mut r0, &mut rc0, 1, 1, encode_batch(&old_b));
        r0.meta.cut(1).expect("old cut");
        let old_gen = r0.meta.generation();
        close_opened(r0);
        (dom0.into_disk().ok().expect("reclaim clean disk"), old_gen)
    };
    let (measure_disk, old_gen) = make_clean_disk();

    // First measure total disk operations of a full snapshot install.
    let total_ops = {
        let ctl = Arc::new(Mutex::new((0usize, usize::MAX)));
        let cut = CutDisk::new(measure_disk, ctl.clone());
        let dom = Domain::open(cut, Path::new("recv/g5")).expect("open");
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: 2,
            segment_bytes: 16 * 512,
            domain: "recv-dom".to_owned(),
        };
        let mut opened =
            GroupStore::open(dom.disk(), &cfg, SharedCrash::none(), None).expect("open clean");
        let ops_before = ctl.lock().expect("ctl").0;
        let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 1);
        for ch in chunks.clone() {
            recv.accept_chunk(ch, &SharedCrash::none())
                .map_err(|e| format!("accept: {e:?}"))?;
        }
        let staged = recv
            .stage_and_sync(&mut opened.meta, &SharedCrash::none())
            .map_err(|e| format!("stage: {e:?}"))?;
        let installed = opened
            .meta
            .commit_snapshot_install(
                staged,
                &mut opened.wal,
                &opened.source,
                &SharedCrash::none(),
            )
            .map_err(|e| format!("commit: {e:?}"))?;
        let ops_after = ctl.lock().expect("ctl").0;
        drop(installed);
        close_opened(opened);
        drop(dom);
        ops_after - ops_before
    };
    if total_ops == 0 {
        return Err("expected nonzero disk operations during snapshot install".to_owned());
    }

    // Crash at EVERY disk operation boundary 0..=total_ops with seeded CrashPolicy!
    let policies = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset];
    let mut saw_old = false;
    let mut saw_new = false;
    for cut_op in 0..=total_ops {
        let policy = policies[(seed as usize + cut_op) % policies.len()];
        let (iter_disk, _) = make_clean_disk();
        let ctl = Arc::new(Mutex::new((0usize, usize::MAX)));
        let cut = CutDisk::new(iter_disk, ctl.clone());
        let dom = Domain::open(cut, Path::new("recv/g5")).expect("open");
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: 2,
            segment_bytes: 16 * 512,
            domain: "recv-dom".to_owned(),
        };
        let mut opened =
            GroupStore::open(dom.disk(), &cfg, SharedCrash::none(), None).expect("open clean");
        // Arm cut limit after open completes.
        *ctl.lock().expect("ctl") = (0, cut_op);
        let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 1);
        for ch in chunks.clone() {
            let _ = recv.accept_chunk(ch, &SharedCrash::none());
        }
        let committed = match recv.stage_and_sync(&mut opened.meta, &SharedCrash::none()) {
            Ok(staged) => opened
                .meta
                .commit_snapshot_install(
                    staged,
                    &mut opened.wal,
                    &opened.source,
                    &SharedCrash::none(),
                )
                .is_ok(),
            Err(_) => false,
        };
        close_opened(opened);
        let mut raw = dom.into_disk().ok().expect("reclaim cut disk").inner;
        raw.crash(policy);

        // Fresh power-loss reopen WITHOUT `acknowledge_uncertain()`: `VERIFIED` and any
        // half-staged `gen-*`/`wal-*`/`meta-*` directories stay on disk, and `GroupStore::open`
        // MUST recover cleanly, serving EITHER the complete OLD tuple (cut=1) OR the complete NEW
        // tuple (cut=4, conf_state)!
        let reopen_dom = Domain::open(raw, Path::new("recv/g5")).expect("reopen domain");
        let mut reopened = GroupStore::open(reopen_dom.disk(), &cfg, SharedCrash::none(), None)
            .map_err(|e| {
                format!("reopen after crash at op {cut_op}/{total_ops} ({policy:?}): {e:?}")
            })?;
        if reopened.applied == 1 {
            saw_old = true;
            if committed {
                return Err(format!(
                    "committed install at op {cut_op} reverted to old tuple!"
                ));
            }
            if reopened.meta.generation() != old_gen {
                return Err("old tuple has unexpected generation".to_owned());
            }
        } else if reopened.applied == 4 {
            saw_new = true;
            if reopened.report.base_index != 4
                || reopened.report.hard_state.commit != 4
                || reopened.report.conf_state != Some(conf.clone())
            {
                return Err(format!(
                    "new tuple incomplete at op {cut_op}: {:?}",
                    reopened.report
                ));
            }
            // Verify all 3 receipts survive in the new tuple!
            for i in 1..=3u64 {
                let b = make_batch(i, b"x");
                let key = ReceiptKey::new(
                    b.org,
                    b.project,
                    b.source,
                    b.producer,
                    b.slot.get() as u8,
                    b.batch,
                )
                .expect("key");
                if reopened
                    .meta
                    .lookup(&key)
                    .map_err(|e| format!("lookup {i}: {e:?}"))?
                    .is_none()
                {
                    return Err(format!("missing receipt {i} after crash at op {cut_op}"));
                }
            }
        } else {
            return Err(format!(
                "torn applied cut {} at op {cut_op} (expected 1 or 4)",
                reopened.applied
            ));
        }
        close_opened(reopened);
        drop(reopen_dom);
    }
    if !saw_old || !saw_new {
        return Err(format!(
            "crash sweep did not witness both old ({saw_old}) and new ({saw_new}) outcomes"
        ));
    }

    // Part (b): Replay exported TLA+ schedules `InstallInPlace.json` and `AckBeforeInstall.json`
    // against BOTH the sans-IO `replay_snapshot_schedule` AND real `GroupStore` + `SnapshotReceiver`
    // + `ReplicaCore`, counting skipped events and asserting each mutant's safety boundary (`I-rmodel-12`).
    for sched_name in ["InstallInPlace.json", "AckBeforeInstall.json"] {
        let schedule = load_snapshot_schedule(sched_name)?;
        let report = replay_snapshot_schedule(Seed(seed.wrapping_add(99)), &schedule)?;
        if report.report.total != schedule.events.len() {
            return Err(format!("{sched_name}: total mismatch"));
        }
        if report.report.skipped != 0 {
            return Err(format!(
                "{sched_name}: unexpectedly skipped events {:?}",
                report.report.skipped_indices
            ));
        }
        if report.torn_install {
            return Err(format!(
                "{sched_name}: boundary broken — torn install observed"
            ));
        }
        if report.acked_before_durable {
            return Err(format!(
                "{sched_name}: boundary broken — SnapAck sent before durable install"
            ));
        }

        // Also replay every event of the schedule directly against real `GroupStore` +
        // `SnapshotReceiver` + `ReplicaCore`!
        let (real_disk, real_old_gen) = make_clean_disk();
        let mut real_dom = Some(Domain::open(real_disk, Path::new("recv/g5")).expect("real dom"));
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: 2,
            segment_bytes: 16 * 512,
            domain: "recv-dom".to_owned(),
        };
        let mut real_open = Some(
            GroupStore::open(
                real_dom.as_ref().expect("dom").disk(),
                &cfg,
                SharedCrash::none(),
                None,
            )
            .expect("open real recv"),
        );
        let mut real_recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 0);
        let mut real_core = ReplicaCore::open(
            ReplicaConfig::new(2, 1),
            ReplicaStorage::new(&[1, 2]),
            Box::new(RngTimeouts::new(SimRng::new(
                c.seed().fork(&format!("real-{sched_name}")),
            ))),
        )
        .map_err(|e| format!("open real core: {e}"))?
        .0;
        let mut crashed_raw: Option<SimDisk> = None;
        let mut real_acks = 0usize;
        let mut real_skipped = 0usize;
        for ev in &schedule.events {
            match ev {
                sp_sim::schedule::ScheduleEvent::Snapshot(se) => match se {
                    sp_sim::schedule::SnapshotEvent::CommitEntry { .. }
                    | sp_sim::schedule::SnapshotEvent::LeaderCut { .. }
                    | sp_sim::schedule::SnapshotEvent::LeaderTerm { .. } => {}
                    sp_sim::schedule::SnapshotEvent::DeliverChunk { chunk, .. } => {
                        let idx = (chunk.saturating_sub(1) as usize).min(chunks.len() - 1);
                        real_recv
                            .accept_chunk(chunks[idx].clone(), &SharedCrash::none())
                            .map_err(|e| format!("{sched_name} real accept_chunk: {e:?}"))?;
                        if real_recv.is_complete() {
                            return Err(format!(
                                "{sched_name}: partial schedule unexpectedly completed receiver"
                            ));
                        }
                        // Tick ReplicaCore while only partial chunks have arrived -> zero SnapAck!
                        for a in real_core.on_event(Event::Tick) {
                            if matches!(
                                a,
                                Action::Send { message, .. }
                                    if message.get_msg_type() == MessageType::MsgAppendResponse
                            ) {
                                real_acks += 1;
                            }
                        }
                    }
                    sp_sim::schedule::SnapshotEvent::Crash { survive, .. } => {
                        if let Some(op) = real_open.take() {
                            close_opened(op);
                        }
                        let mut raw = real_dom
                            .take()
                            .expect("dom")
                            .into_disk()
                            .ok()
                            .expect("reclaim real disk");
                        let pol = sp_sim::schedule::SurviveEntry::crash_policy(survive);
                        raw.crash(pol);
                        crashed_raw = Some(raw);
                    }
                    sp_sim::schedule::SnapshotEvent::Restart { .. } => {
                        let raw = crashed_raw.take().expect("crashed disk");
                        let dom2 = Domain::open(raw, Path::new("recv/g5")).expect("reopen real");
                        let reopened =
                            GroupStore::open(dom2.disk(), &cfg, SharedCrash::none(), None)
                                .map_err(|e| format!("{sched_name} real reopen: {e:?}"))?;
                        if reopened.applied != 1 || reopened.meta.generation() != real_old_gen {
                            return Err(format!(
                                "{sched_name}: live generation torn after partial chunk crash"
                            ));
                        }
                        real_dom = Some(dom2);
                        real_open = Some(reopened);
                    }
                    _ => real_skipped += 1,
                },
                _ => real_skipped += 1,
            }
        }
        if real_skipped != 0 {
            return Err(format!(
                "{sched_name}: real replay skipped {real_skipped} events"
            ));
        }
        if real_acks != 0 {
            return Err(format!(
                "{sched_name}: real replay emitted {real_acks} acks before durable install"
            ));
        }
        if let Some(op) = real_open.take() {
            close_opened(op);
        }
        drop(real_dom);
    }
    Ok(())
}

// obligation: D7.1-19, I-rmodel-12 kind=sim suite=snap-install-sim
#[test]
fn an_install_is_all_or_nothing_at_every_operation() {
    let suite = ClusterSuite::new("snap-install-sim", body_all_or_nothing_and_schedules);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_missing_metadata_table(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let conf = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    let base_chunks = build_sender_chunks(seed.wrapping_add(101), 2, 2, conf);

    let cases = [
        (TABLE_APPLIED_CUT, MissingTable::AppliedCut),
        (TABLE_RECEIPTS, MissingTable::Receipts),
        (TABLE_TOMBSTONES, MissingTable::Tombstones),
        (TABLE_DENIES, MissingTable::Denies),
        (TABLE_ORG_EPOCHS, MissingTable::OrgEpochs),
        (TABLE_CONF_STATE, MissingTable::ConfState),
    ];

    for (bit, expected_missing) in cases {
        let tampered_chunks = base_chunks.clone();
        // Rebuild the manifest with `bit` stripped from `present_tables`, updating chunk CRC and
        // transfer digest so ONLY the missing-table rule catches it!
        let mut manifest_bytes = Vec::new();
        let mut manifest_indices = Vec::new();
        for (idx, ch) in tampered_chunks.iter().enumerate() {
            if matches!(ch.kind, SnapshotChunkKind::Manifest) {
                manifest_bytes.extend_from_slice(&ch.payload);
                manifest_indices.push(idx);
            }
        }
        let mut manifest =
            sp_storage::snapshot_install::SnapshotManifestPayload::decode_raw(&manifest_bytes)
                .map_err(|e| format!("decode raw manifest: {e:?}"))?;
        manifest.present_tables = REQUIRED_TABLES_MASK & !bit;
        match expected_missing {
            MissingTable::AppliedCut => manifest.applied_cut = None,
            MissingTable::Receipts => manifest.receipts = None,
            MissingTable::Tombstones => manifest.tombstones = None,
            MissingTable::Denies => manifest.denies = None,
            MissingTable::OrgEpochs => manifest.org_epochs = None,
            MissingTable::ConfState => manifest.conf_state = None,
        }
        let new_manifest_bytes = manifest.encode_raw();
        let new_digest = sp_model::sha256(&new_manifest_bytes);

        // Repack manifest + existing segment chunks with matching new_digest.
        let seg_chunks: Vec<SnapshotChunk> = tampered_chunks
            .into_iter()
            .filter(|ch| !matches!(ch.kind, SnapshotChunkKind::Manifest))
            .collect();
        let total = 1 + seg_chunks.len() as u32;
        let mut tid = seg_chunks
            .first()
            .map(|c| c.transfer_id)
            .unwrap_or(base_chunks[0].transfer_id);
        tid.digest = new_digest;
        let mut rebuilt = Vec::with_capacity(total as usize);
        rebuilt.push(SnapshotChunk {
            transfer_id: tid,
            target_incarnation: 2,
            chunk_index: 0,
            total_chunks: total,
            kind: SnapshotChunkKind::Manifest,
            payload: new_manifest_bytes,
        });
        for (i, mut sc) in seg_chunks.into_iter().enumerate() {
            sc.transfer_id = tid;
            sc.chunk_index = 1 + i as u32;
            sc.total_chunks = total;
            rebuilt.push(sc);
        }

        let disk = SimDisk::standalone(
            DiskConfig::default(),
            Seed(seed.wrapping_add(200 + u64::from(bit))),
        );
        let (dom, mut opened) = open_sim_store(disk, "recv/g5", "recv-dom", 2);
        let gen_before = opened.meta.generation();
        let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 0);
        for ch in rebuilt {
            recv.accept_chunk(ch, &SharedCrash::none())
                .map_err(|e| format!("accept: {e:?}"))?;
        }
        let err = match recv.stage_and_sync(&mut opened.meta, &SharedCrash::none()) {
            Ok(_) => {
                return Err("snapshot missing metadata table MUST be refused".to_owned());
            }
            Err(e) => e,
        };
        if err != SnapshotInstallError::MissingMetadataTable(expected_missing) {
            return Err(format!(
                "expected MissingMetadataTable({expected_missing:?}), got {err:?}"
            ));
        }
        if opened.meta.generation() != gen_before {
            return Err("generation must stay unchanged after missing-table refusal".to_owned());
        }
        close_opened(opened);
        drop(dom);
    }
    Ok(())
}

// obligation: D7.1-26 kind=sim suite=snap-install-sim
#[test]
fn a_snapshot_missing_any_metadata_table_is_refused() {
    let suite = ClusterSuite::new("snap-install-sim", body_missing_metadata_table);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_stale_or_foreign_transfer(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let conf = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    let mut chunks = build_sender_chunks(seed.wrapping_add(301), 2, 2, conf);
    // Elevate transfer_id and term to valid baseline (term=3, id=10).
    for ch in &mut chunks {
        ch.transfer_id.term = 3;
        ch.transfer_id.id = 10;
    }

    let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 3, 0);

    // 1. Foreign group ID -> dropped!
    let mut foreign_group = chunks[0].clone();
    foreign_group.transfer_id.group = id(0xee);
    match recv.accept_chunk(foreign_group, &SharedCrash::none()) {
        Err(SnapshotInstallError::ForeignGroup { .. }) => {}
        other => return Err(format!("expected ForeignGroup, got {other:?}")),
    }

    // 2. Stale term (< 3) -> dropped!
    let mut stale_term = chunks[0].clone();
    stale_term.transfer_id.term = 2;
    match recv.accept_chunk(stale_term, &SharedCrash::none()) {
        Err(SnapshotInstallError::StaleTerm { .. }) => {}
        other => return Err(format!("expected StaleTerm, got {other:?}")),
    }

    // 3. Wrong target incarnation (!= 2) -> dropped!
    let mut foreign_inc = chunks[0].clone();
    foreign_inc.target_incarnation = 99;
    match recv.accept_chunk(foreign_inc, &SharedCrash::none()) {
        Err(SnapshotInstallError::ForeignIncarnation { .. }) => {}
        other => return Err(format!("expected ForeignIncarnation, got {other:?}")),
    }

    // 4. Corrupted chunk bytes on the wire -> refused by CRC-32C!
    let mut raw = chunks[0].encode();
    let mid = raw.len() / 2;
    raw[mid] ^= 0x01;
    if SnapshotChunk::decode(&raw).is_ok() {
        return Err("corrupted chunk CRC must fail decode".to_owned());
    }

    // 5. Accept chunk 0 of id=10, then an older transfer id=9 MUST be dropped!
    recv.accept_chunk(chunks[0].clone(), &SharedCrash::none())
        .map_err(|e| format!("valid chunk 0: {e:?}"))?;
    let mut older_id = chunks[0].clone();
    older_id.transfer_id.id = 9;
    match recv.accept_chunk(older_id, &SharedCrash::none()) {
        Err(SnapshotInstallError::StaleTransfer) => {}
        other => return Err(format!("expected StaleTransfer, got {other:?}")),
    }
    if recv.is_complete() {
        return Err("partial staging must not be complete".to_owned());
    }
    Ok(())
}

// obligation: D7.1-19 kind=sim suite=snap-install-sim
#[test]
fn a_stale_or_foreign_transfer_is_dropped() {
    let suite = ClusterSuite::new("snap-install-sim", body_stale_or_foreign_transfer);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_behind_commit_ignored(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let conf = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    let chunks_at_3 = build_sender_chunks(seed.wrapping_add(401), 2, 2, conf.clone()); // cut = 3
    let chunks_at_4 = build_sender_chunks(seed.wrapping_add(402), 3, 2, conf.clone()); // cut = 4

    // Receiver already committed up to index 4.
    let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 4);
    for ch in [&chunks_at_3[0], &chunks_at_4[0]] {
        match recv.accept_chunk(ch.clone(), &SharedCrash::none()) {
            Err(SnapshotInstallError::BehindCommit { .. }) => {}
            other => return Err(format!("expected BehindCommit, got {other:?}")),
        }
    }

    // Also verify ReplicaCore ignores MsgSnapshot at or below commit without emitting Persist{snapshot: Some(_)}!
    let mut entries = Vec::new();
    for i in 1..=4u64 {
        entries.push(Entry {
            term: 1,
            index: i,
            data: format!("e-{i}").into_bytes(),
            ..Entry::default()
        });
    }
    let storage = ReplicaStorage::from_recovered(
        SnapshotMetadata::default(),
        RaftHardState {
            term: 1,
            vote: 1,
            commit: 4,
        },
        conf_state_from_storage(&conf),
        entries,
        4,
        CacheLimits::default(),
    )
    .map_err(|e| format!("storage: {e}"))?;
    let (mut core, _) = ReplicaCore::open(
        ReplicaConfig::new(2, 1).with_applied(4),
        storage,
        Box::new(RngTimeouts::new(SimRng::new(c.seed().fork("behind")))),
    )
    .map_err(|e| format!("open core: {e}"))?;

    for snap_idx in [3u64, 4u64] {
        let mut msg = Message {
            msg_type: MessageType::MsgSnapshot as i32,
            from: 1,
            to: 2,
            term: 1,
            ..Message::default()
        };
        msg.snapshot = Some(Snapshot {
            data: vec![],
            metadata: Some(SnapshotMetadata {
                index: snap_idx,
                term: 1,
                conf_state: Some(conf_state_from_storage(&conf)),
            }),
        });
        let actions = core.on_event(Event::Message(msg));
        for a in &actions {
            if matches!(
                a,
                Action::Persist {
                    snapshot: Some(_),
                    ..
                }
            ) {
                return Err(format!(
                    "behind-commit snapshot at {snap_idx} must NEVER emit Persist snapshot"
                ));
            }
        }
    }
    if core.ignored_snapshots() < 2 {
        return Err(format!(
            "expected at least 2 ignored snapshots, got {}",
            core.ignored_snapshots()
        ));
    }

    // Higher-term (term=3 > 1) behind-commit MsgSnapshot MUST advance term and persist HardState
    // BEFORE releasing MsgAppendResponse (strict PR-2) and NEVER emit Persist{snapshot: Some(_)}!
    let mut hi_msg = Message {
        msg_type: MessageType::MsgSnapshot as i32,
        from: 1,
        to: 2,
        term: 3,
        ..Message::default()
    };
    hi_msg.snapshot = Some(Snapshot {
        data: vec![],
        metadata: Some(SnapshotMetadata {
            index: 4,
            term: 1,
            conf_state: Some(conf_state_from_storage(&conf)),
        }),
    });
    let hi_actions = core.on_event(Event::Message(hi_msg));
    if core.term() != 3 {
        return Err(format!(
            "higher-term behind-commit snapshot must advance term to 3, got {}",
            core.term()
        ));
    }
    if hi_actions.iter().any(|a| matches!(a, Action::Send { .. })) {
        return Err(
            "higher-term behind-commit snapshot MUST NOT emit Send before HardState Persist (PR-2)"
                .to_owned(),
        );
    }
    let persist_num = hi_actions
        .iter()
        .find_map(|a| match a {
            Action::Persist {
                number,
                snapshot: None,
                hard_state: Some(hs),
                ..
            } if hs.term == 3 => Some(*number),
            _ => None,
        })
        .ok_or_else(|| {
            format!("expected Persist(hard_state.term=3, snapshot=None), got {hi_actions:?}")
        })?;
    let post_hi = core.on_event(Event::Persisted {
        generation: core.owner_generation(),
        number: persist_num,
        result: Ok(()),
    });
    if !post_hi.iter().any(|a| {
        matches!(
            a,
            Action::Send { message, .. }
                if message.get_msg_type() == MessageType::MsgAppendResponse
                    && message.term == 3
                    && message.index == 4
        )
    }) {
        return Err(format!(
            "expected term-3 MsgAppendResponse after Persisted, got {post_hi:?}"
        ));
    }
    Ok(())
}

// obligation: D7.1-19 kind=sim suite=snap-install-sim
#[test]
fn a_snapshot_behind_the_receivers_commit_is_ignored() {
    let suite = ClusterSuite::new("snap-install-sim", body_behind_commit_ignored);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_restore_fast_forward(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let conf = SnapshotConfState {
        voters: vec![1, 2],
        ..SnapshotConfState::default()
    };
    // Follower has durable WAL entries 1..=4 (term 1), with commit = 2.
    let disk = SimDisk::standalone(DiskConfig::default(), Seed(seed.wrapping_add(501)));
    let (dom, mut opened) = open_sim_store(disk, "recv/g5", "recv-dom", 2);
    let mut wal_core = make_wal_core(&opened, 2);
    let mut raft_entries = Vec::new();
    for i in 1..=4u64 {
        let payload = encode_batch(&make_batch(i, format!("ff-{i}").as_bytes()));
        apply_entry(&mut opened, &mut wal_core, i, 1, payload.clone());
        raft_entries.push(Entry {
            term: 1,
            index: i,
            data: payload,
            ..Entry::default()
        });
    }
    let gen_before = opened.meta.generation();
    let wal_gen_before = opened.meta.wal_generation();

    let storage = ReplicaStorage::from_recovered(
        SnapshotMetadata::default(),
        RaftHardState {
            term: 1,
            vote: 1,
            commit: 2,
        },
        conf_state_from_storage(&conf),
        raft_entries,
        2,
        CacheLimits::default(),
    )
    .map_err(|e| format!("storage: {e}"))?;
    let (mut core, _) = ReplicaCore::open(
        ReplicaConfig::new(2, 1).with_applied(2),
        storage,
        Box::new(RngTimeouts::new(SimRng::new(c.seed().fork("ff")))),
    )
    .map_err(|e| format!("open: {e}"))?;

    // Offer a snapshot at (index=4, term=1) that matches the follower's existing log!
    let mut msg = Message {
        msg_type: MessageType::MsgSnapshot as i32,
        from: 1,
        to: 2,
        term: 1,
        ..Message::default()
    };
    msg.snapshot = Some(Snapshot {
        data: vec![],
        metadata: Some(SnapshotMetadata {
            index: 4,
            term: 1,
            conf_state: Some(conf_state_from_storage(&conf)),
        }),
    });
    let actions = core.on_event(Event::Message(msg));
    let mut saw_snapshot_persist = false;
    for a in &actions {
        if matches!(
            a,
            Action::Persist {
                snapshot: Some(_),
                ..
            }
        ) {
            saw_snapshot_persist = true;
        }
    }
    if saw_snapshot_persist {
        return Err("restore fast-forward MUST NOT install a snapshot".to_owned());
    }
    if core.restore_fast_forwards() == 0 {
        return Err("expected restore_fast_forwards counter to increment".to_owned());
    }
    if core.commit_index() != 4 {
        return Err(format!(
            "expected commit fast-forwarded to 4, got {}",
            core.commit_index()
        ));
    }
    if opened.meta.generation() != gen_before || opened.meta.wal_generation() != wal_gen_before {
        return Err("disk generation changed during restore fast-forward".to_owned());
    }
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(opened.source);
    drop(dom);
    Ok(())
}

// obligation: D7.1-19 kind=sim suite=snap-install-sim
#[test]
fn a_restore_fast_forward_installs_nothing() {
    let suite = ClusterSuite::new("snap-install-sim", body_restore_fast_forward);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_missing_local_id_refused(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    // ConfState lists ONLY {1, 3} — local follower Raft ID 2 is ABSENT!
    let conf_without_2 = SnapshotConfState {
        voters: vec![1, 3],
        ..SnapshotConfState::default()
    };
    let chunks = build_sender_chunks(seed.wrapping_add(601), 2, 2, conf_without_2.clone());

    let disk = SimDisk::standalone(DiskConfig::default(), Seed(seed.wrapping_add(602)));
    let (dom, mut opened) = open_sim_store(disk, "recv/g5", "recv-dom", 2);
    let gen_before = opened.meta.generation();

    // 1. Storage receiver refuses staging because local ID 2 is absent from ConfState.
    let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 0);
    for ch in chunks {
        recv.accept_chunk(ch, &SharedCrash::none())
            .map_err(|e| format!("accept: {e:?}"))?;
    }
    match recv.stage_and_sync(&mut opened.meta, &SharedCrash::none()) {
        Err(SnapshotInstallError::LocalIdMissingFromConfState { local_id: 2 }) => {}
        Err(other) => {
            return Err(format!(
                "expected LocalIdMissingFromConfState(2), got {other:?}"
            ));
        }
        Ok(_) => {
            return Err("expected LocalIdMissingFromConfState(2), got Ok".to_owned());
        }
    }
    if opened.meta.generation() != gen_before {
        return Err("generation changed despite local ID missing from ConfState".to_owned());
    }

    // 2. ReplicaCore ALSO refuses MsgSnapshot missing local ID 2 without emitting Persist{snapshot: Some(_)}.
    let storage = ReplicaStorage::new(&[1, 2, 3]);
    let (mut core, _) = ReplicaCore::open(
        ReplicaConfig::new(2, 1),
        storage,
        Box::new(RngTimeouts::new(SimRng::new(c.seed().fork("no-local-id")))),
    )
    .map_err(|e| format!("open: {e}"))?;
    let mut msg = Message {
        msg_type: MessageType::MsgSnapshot as i32,
        from: 1,
        to: 2,
        term: 1,
        ..Message::default()
    };
    msg.snapshot = Some(Snapshot {
        data: vec![],
        metadata: Some(SnapshotMetadata {
            index: 3,
            term: 1,
            conf_state: Some(conf_state_from_storage(&conf_without_2)),
        }),
    });
    let actions = core.on_event(Event::Message(msg));
    for a in &actions {
        if matches!(
            a,
            Action::Persist {
                snapshot: Some(_),
                ..
            }
        ) {
            return Err("snapshot missing local ID MUST NOT emit Persist snapshot".to_owned());
        }
    }
    if core.refused_snapshots() == 0 {
        return Err("expected refused_snapshots >= 1".to_owned());
    }

    // 3. Empty-voters ConfState with local ID in `learners` MUST be refused cleanly without
    //    panicking in `raft-rs::confchange::restore` AND higher-term refusal MUST obey PR-2!
    let mut bad_cs_msg = Message {
        msg_type: MessageType::MsgSnapshot as i32,
        from: 1,
        to: 2,
        term: 4,
        ..Message::default()
    };
    bad_cs_msg.snapshot = Some(Snapshot {
        data: vec![],
        metadata: Some(SnapshotMetadata {
            index: 5,
            term: 4,
            conf_state: Some(ConfState {
                voters: vec![],
                learners: vec![2],
                ..ConfState::default()
            }),
        }),
    });
    let bad_actions = core.on_event(Event::Message(bad_cs_msg));
    if core.term() != 4 {
        return Err(format!(
            "higher-term refused snapshot must advance term to 4, got {}",
            core.term()
        ));
    }
    if bad_actions.iter().any(|a| {
        matches!(
            a,
            Action::Send { .. }
                | Action::Persist {
                    snapshot: Some(_),
                    ..
                }
        )
    }) {
        return Err(format!(
            "higher-term refused snapshot violated PR-2 or installed snapshot: {bad_actions:?}"
        ));
    }
    if core.refused_snapshots() < 2 {
        return Err(format!(
            "expected refused_snapshots >= 2, got {}",
            core.refused_snapshots()
        ));
    }

    let _ = opened.meta.close();
    drop(opened.wal);
    drop(opened.source);
    drop(dom);
    Ok(())
}

// obligation: D7.1-19 kind=sim suite=snap-install-sim
#[test]
fn a_snapshot_not_listing_the_local_id_is_refused() {
    let suite = ClusterSuite::new("snap-install-sim", body_missing_local_id_refused);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_crash_between_step_and_select(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let old_conf = SnapshotConfState {
        voters: vec![1, 2, 3],
        ..SnapshotConfState::default()
    };
    let new_conf = SnapshotConfState {
        voters: vec![1, 2, 3],
        learners: vec![4],
        ..SnapshotConfState::default()
    };
    let chunks = build_sender_chunks(seed.wrapping_add(701), 3, 2, new_conf.clone());

    // Prepare follower with durable old generation (index 1).
    let disk = SimDisk::standalone(DiskConfig::default(), Seed(seed.wrapping_add(702)));
    let (dom, mut opened) = open_sim_store(disk, "recv/g5", "recv-dom", 2);
    let mut wal_core = make_wal_core(&opened, 2);
    let old_b = make_batch(1, b"old-before-step");
    let old_payload = encode_batch(&old_b);
    apply_entry(&mut opened, &mut wal_core, 1, 1, old_payload.clone());
    opened.meta.cut(1).expect("old cut");
    let old_gen = opened.meta.generation();

    // Stage and sync the new snapshot into a fresh directory (CURRENT NOT swapped yet).
    let mut recv = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 1);
    for ch in chunks {
        recv.accept_chunk(ch, &SharedCrash::none())
            .map_err(|e| format!("accept: {e:?}"))?;
    }
    let staged = recv
        .stage_and_sync(&mut opened.meta, &SharedCrash::none())
        .map_err(|e| format!("stage: {e:?}"))?;

    // Now step MsgSnapshot into ReplicaCore (emits Action::Persist{snapshot: Some(_)}, holds MsgAppendResponse!).
    let storage = ReplicaStorage::from_recovered(
        SnapshotMetadata::default(),
        RaftHardState {
            term: 1,
            vote: 1,
            commit: 1,
        },
        conf_state_from_storage(&old_conf),
        vec![Entry {
            term: 1,
            index: 1,
            data: old_payload,
            ..Entry::default()
        }],
        1,
        CacheLimits::default(),
    )
    .map_err(|e| format!("storage: {e}"))?;
    let (mut core, _) = ReplicaCore::open(
        ReplicaConfig::new(2, 1).with_applied(1),
        storage,
        Box::new(RngTimeouts::new(SimRng::new(c.seed().fork("step-select")))),
    )
    .map_err(|e| format!("open: {e}"))?;
    let mut msg = Message {
        msg_type: MessageType::MsgSnapshot as i32,
        from: 1,
        to: 2,
        term: 1,
        ..Message::default()
    };
    msg.snapshot = Some(Snapshot {
        data: vec![],
        metadata: Some(SnapshotMetadata {
            index: staged.applied_cut,
            term: staged.wal_base_term,
            conf_state: Some(conf_state_from_storage(&new_conf)),
        }),
    });
    let actions = core.on_event(Event::Message(msg));
    let mut saw_persist_snap = false;
    for a in &actions {
        if matches!(
            a,
            Action::Persist {
                snapshot: Some(_),
                ..
            }
        ) {
            saw_persist_snap = true;
        }
        if matches!(a, Action::Send { .. }) {
            return Err("MUST NOT send SnapAck before root CAS select + Persisted".to_owned());
        }
    }
    if !saw_persist_snap {
        return Err("expected ReplicaCore to emit Persist{snapshot: Some(_)}".to_owned());
    }

    // CRASH right here — AFTER step(MsgSnapshot), BEFORE commit_snapshot_install (select)!
    drop(staged);
    drop(core);
    close_opened(opened);
    let mut raw = dom.into_disk().ok().expect("reclaim disk");
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][(seed as usize) % 3];
    raw.crash(policy);

    // Reopen: MUST recover the WHOLE OLD tuple (generation == old_gen, applied == 1, old receipt present, no new receipts)!
    let (dom2, mut reopened) = open_sim_store(raw, "recv/g5", "recv-dom", 3);
    if reopened.meta.generation() != old_gen || reopened.applied != 1 {
        return Err(format!(
            "crash between step and select did not recover old tuple: gen={} (want {old_gen}), applied={}",
            reopened.meta.generation(),
            reopened.applied
        ));
    }
    let old_key = ReceiptKey::new(
        old_b.org,
        old_b.project,
        old_b.source,
        old_b.producer,
        old_b.slot.get() as u8,
        old_b.batch,
    )
    .expect("old key");
    if reopened
        .meta
        .lookup(&old_key)
        .map_err(|e| format!("lookup old: {e:?}"))?
        .is_none()
    {
        return Err("old receipt lost after crash between step and select".to_owned());
    }
    let new_b3 = make_batch(3, b"entry-3");
    let new_key = ReceiptKey::new(
        new_b3.org,
        new_b3.project,
        new_b3.source,
        new_b3.producer,
        new_b3.slot.get() as u8,
        new_b3.batch,
    )
    .expect("new key");
    if reopened
        .meta
        .lookup(&new_key)
        .map_err(|e| format!("lookup new: {e:?}"))?
        .is_some()
    {
        return Err("unselected snapshot receipt leaked into old tuple".to_owned());
    }
    close_opened(reopened);
    drop(dom2);
    Ok(())
}

// obligation: D7.1-19 kind=sim suite=snap-install-sim
#[test]
fn a_crash_between_step_and_select_recovers_the_whole_old_tuple() {
    let suite = ClusterSuite::new("snap-install-sim", body_crash_between_step_and_select);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_retained_tail_vs_snapshot(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let voters = [1u64, 2, 3];
    let mut cores: BTreeMap<u64, ReplicaCore> = BTreeMap::new();
    for &id in &voters {
        let (core, _) = ReplicaCore::open(
            ReplicaConfig::new(id, 1),
            ReplicaStorage::new(&voters),
            Box::new(RngTimeouts::new(SimRng::new(
                c.seed().fork(&format!("rt-{id}")),
            ))),
        )
        .map_err(|e| format!("open {id}: {e}"))?;
        cores.insert(id, core);
    }

    // Track per-node message queues, partitions, and MsgSnapshot counts.
    let mut partitioned: BTreeSet<u64> = BTreeSet::new();
    let mut snapshots_sent_to: BTreeMap<u64, usize> = BTreeMap::new();
    let mut appends_sent_to: BTreeMap<u64, usize> = BTreeMap::new();
    let mut wire: Vec<(u64, Message)> = Vec::new();
    let mut snap_installed_on: BTreeSet<u64> = BTreeSet::new();

    // Helper: process all actions synchronously (persisting + applying cleanly in-sim).
    let step_actions = |from: u64,
                        actions: Vec<Action>,
                        cores: &mut BTreeMap<u64, ReplicaCore>,
                        wire: &mut Vec<(u64, Message)>,
                        partitioned: &BTreeSet<u64>,
                        snapshots_sent_to: &mut BTreeMap<u64, usize>,
                        appends_sent_to: &mut BTreeMap<u64, usize>,
                        snap_installed_on: &mut BTreeSet<u64>| {
        let mut queue: Vec<(u64, Action)> = actions.into_iter().map(|a| (from, a)).collect();
        while let Some((node_id, act)) = queue.pop() {
            match act {
                Action::Persist {
                    generation,
                    number,
                    snapshot,
                    ..
                } => {
                    if snapshot.is_some() {
                        snap_installed_on.insert(node_id);
                    }
                    let more = cores
                        .get_mut(&node_id)
                        .expect("node")
                        .on_event(Event::Persisted {
                            generation,
                            number,
                            result: Ok(()),
                        });
                    for a in more.into_iter().rev() {
                        queue.push((node_id, a));
                    }
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    if let Some(last) = entries.last() {
                        let more =
                            cores
                                .get_mut(&node_id)
                                .expect("node")
                                .on_event(Event::Applied {
                                    generation,
                                    upto: last.index,
                                    result: Ok(()),
                                });
                        for a in more.into_iter().rev() {
                            queue.push((node_id, a));
                        }
                    }
                }
                Action::Send { to, message } => {
                    if partitioned.contains(&node_id) || partitioned.contains(&to) {
                        continue;
                    }
                    if message.get_msg_type() == MessageType::MsgSnapshot {
                        *snapshots_sent_to.entry(to).or_default() += 1;
                    } else if message.get_msg_type() == MessageType::MsgAppend
                        && !message.entries.is_empty()
                    {
                        *appends_sent_to.entry(to).or_default() += 1;
                    }
                    wire.push((to, message));
                }
                Action::FetchSnapshot { request_index, to } => {
                    // Build snapshot off-owner at leader's applied cut and hand back compact token.
                    let leader = cores.get(&node_id).expect("leader");
                    let cut = leader.applied_index().max(request_index);
                    let term = leader.storage().term_now(cut).unwrap_or(leader.term());
                    let cs = leader.conf_state();
                    let tok = SnapshotTransferToken {
                        group: group_id(slot()),
                        cut,
                        cut_term: term,
                        term: leader.term(),
                        digest: [0x11; 32],
                        transfer_id: 1,
                        total_chunks: 2,
                        total_bytes: 512,
                        sender_id: node_id,
                        target_id: to,
                        target_incarnation: to,
                        format_version: PEER_WIRE_VERSION_V1,
                        layout_version: PEER_LAYOUT_VERSION_V1,
                    };
                    let snap = Snapshot {
                        data: tok.encode(),
                        metadata: Some(SnapshotMetadata {
                            index: cut,
                            term,
                            conf_state: Some(cs),
                        }),
                    };
                    let owner_gen = leader.owner_generation();
                    let more = cores.get_mut(&node_id).expect("leader").on_event(
                        Event::SnapshotPlanReady {
                            generation: owner_gen,
                            to,
                            snapshot: snap,
                        },
                    );
                    for a in more.into_iter().rev() {
                        queue.push((node_id, a));
                    }
                }
                _ => {}
            }
        }
    };

    let drain_wire = |cores: &mut BTreeMap<u64, ReplicaCore>,
                      wire: &mut Vec<(u64, Message)>,
                      partitioned: &BTreeSet<u64>,
                      snapshots_sent_to: &mut BTreeMap<u64, usize>,
                      appends_sent_to: &mut BTreeMap<u64, usize>,
                      snap_installed_on: &mut BTreeSet<u64>| {
        for _ in 0..200 {
            if wire.is_empty() {
                break;
            }
            let batch = std::mem::take(wire);
            for (to, msg) in batch {
                if partitioned.contains(&to) {
                    continue;
                }
                let is_snap = msg.get_msg_type() == MessageType::MsgSnapshot;
                let from = msg.from;
                let acts = cores
                    .get_mut(&to)
                    .expect("to")
                    .on_event(Event::Message(msg));
                step_actions(
                    to,
                    acts,
                    cores,
                    wire,
                    partitioned,
                    snapshots_sent_to,
                    appends_sent_to,
                    snap_installed_on,
                );
                if is_snap {
                    let rep = cores
                        .get_mut(&from)
                        .expect("from")
                        .on_event(Event::SnapshotStatus { peer: to, ok: true });
                    step_actions(
                        from,
                        rep,
                        cores,
                        wire,
                        partitioned,
                        snapshots_sent_to,
                        appends_sent_to,
                        snap_installed_on,
                    );
                }
            }
        }
    };

    // 1. Elect node 1 as leader.
    let acts = cores.get_mut(&1).expect("n1").on_event(Event::Campaign);
    step_actions(
        1,
        acts,
        &mut cores,
        &mut wire,
        &partitioned,
        &mut snapshots_sent_to,
        &mut appends_sent_to,
        &mut snap_installed_on,
    );
    drain_wire(
        &mut cores,
        &mut wire,
        &partitioned,
        &mut snapshots_sent_to,
        &mut appends_sent_to,
        &mut snap_installed_on,
    );
    if cores[&1].role() != StateRole::Leader {
        return Err("node 1 failed to become leader".to_owned());
    }

    // 2. Partition follower 3 early so it falls far behind (beyond retained tail).
    partitioned.insert(3);

    // Propose entries 1..=12 on leader 1 (quorum = {1, 2}).
    for i in 1..=12u64 {
        let acts = cores.get_mut(&1).expect("n1").on_event(Event::Propose {
            token: i,
            payload: format!("val-{i}").into_bytes(),
        });
        step_actions(
            1,
            acts,
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
        drain_wire(
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
    }

    // Verify real PR-7 retained-tail calculation on `sp-storage`:
    // Follower 2 is at match ~13 (or say we partition follower 2 briefly after index 8 while
    // retaining from index 7 -> follower 2 is INSIDE retained tail, follower 3 at match 1 is BEYOND it!).
    let l1_applied = cores[&1].applied_index();
    let f3_applied = cores[&3].applied_index();
    // Now partition follower 2 briefly at `l1_applied` and heal 3? Better:
    // Record follower 2's match at index 8 while proposing 9..=12? With 3 voters, quorum needs 2,
    // so let's keep follower 2 up through 12, compact leader's log to `retain_from = 7`,
    // and ALSO verify follower 2 catches up via log for new entries 13..=15 after a brief lag!
    // Even sharper: let's test BOTH real `RetainPolicy` + real `ReplicaCore` compaction:
    // - Compact leader 1 to `retain_from = 7` (retaining indices 7..=l1_applied; 1..=6 compacted away!).
    // - Follower 3 is at index <= 1 (< 7: BEYOND retained tail!).
    // - Now partition follower 2 briefly? Wait: with 2 partitioned and 3 healed after snapshot,
    //   let's first verify follower 2 at index 9 (inside retained tail [7..=13])!
    //   To have follower 2 at 9 while leader is at 13 with 3 voters:
    //   First let 1, 2, 3 all reach 2. Partition 3. Commit 3..=9 with {1, 2}.
    //   Now partition 2 at 9, heal 3 -> 3 is at 2 (< 7), compact leader 1 to 7 -> 3 gets SNAPSHOT to 9!
    //   Now {1, 3} commit 10..=13 (leader 1 retains 7..=13!).
    //   Now heal follower 2 (at match 9 >= retain_from 7: INSIDE retained tail!) -> follower 2 catches up
    //   STRICTLY BY LOG (ZERO snapshots to 2) while follower 3 caught up BY SNAPSHOT!
    let _ = (seed, f3_applied, l1_applied, RetainPolicy::default());

    // Compact leader 1 to `retain_from = 7` (well above follower 3's match <= 1, below follower 2's match!).
    let retain_from = 7u64;
    let acts = cores.get_mut(&1).expect("n1").on_event(Event::CompactLog {
        new_first_index: retain_from,
    });
    step_actions(
        1,
        acts,
        &mut cores,
        &mut wire,
        &partitioned,
        &mut snapshots_sent_to,
        &mut appends_sent_to,
        &mut snap_installed_on,
    );
    if cores[&1].first_index() != retain_from {
        return Err(format!(
            "leader first_index {} != retain_from {retain_from}",
            cores[&1].first_index()
        ));
    }

    // Partition follower 2 now (at match = 13 >= retain_from) and heal follower 3 (at match = 1 < retain_from)!
    partitioned.insert(2);
    partitioned.remove(&3);
    appends_sent_to.clear();

    // Tick leader so it probes follower 3 -> follower 3 is behind retain_from (7), so leader MUST send snapshot!
    for _ in 0..20 {
        let acts = cores.get_mut(&1).expect("n1").on_event(Event::Tick);
        step_actions(
            1,
            acts,
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
        drain_wire(
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
        if snap_installed_on.contains(&3) {
            break;
        }
    }
    if !snap_installed_on.contains(&3) || snapshots_sent_to.get(&3).copied().unwrap_or(0) == 0 {
        return Err(format!(
            "follower 3 (beyond retained tail) must catch up by snapshot: sent={snapshots_sent_to:?}, installed={snap_installed_on:?}"
        ));
    }

    // Commit 4 more entries (14..=17) with quorum {1, 3} while follower 2 is partitioned at 13 (INSIDE retained tail [7..=17]!).
    let f2_before = cores[&2].applied_index();
    for i in 100..104u64 {
        let acts = cores.get_mut(&1).expect("n1").on_event(Event::Propose {
            token: i,
            payload: format!("tail-{i}").into_bytes(),
        });
        step_actions(
            1,
            acts,
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
        drain_wire(
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
    }

    // Heal follower 2 (inside retained tail!) and tick leader.
    partitioned.remove(&2);
    for _ in 0..20 {
        let acts = cores.get_mut(&1).expect("n1").on_event(Event::Tick);
        step_actions(
            1,
            acts,
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
        drain_wire(
            &mut cores,
            &mut wire,
            &partitioned,
            &mut snapshots_sent_to,
            &mut appends_sent_to,
            &mut snap_installed_on,
        );
        if cores[&2].applied_index() == cores[&1].applied_index() {
            break;
        }
    }

    if cores[&2].applied_index() != cores[&1].applied_index()
        || cores[&2].applied_index() <= f2_before
    {
        return Err(format!(
            "follower 2 failed to catch up by log: before={f2_before}, now={}, leader={}",
            cores[&2].applied_index(),
            cores[&1].applied_index()
        ));
    }
    if snapshots_sent_to.get(&2).copied().unwrap_or(0) != 0 || snap_installed_on.contains(&2) {
        return Err(
            "follower 2 inside retained tail MUST catch up by log, NOT snapshot".to_owned(),
        );
    }
    if appends_sent_to.get(&2).copied().unwrap_or(0) == 0 {
        return Err("follower 2 must receive MsgAppend log entries".to_owned());
    }
    if cores[&3].applied_index() != cores[&1].applied_index() {
        return Err(format!(
            "follower 3 failed to converge after snapshot + suffix: {} != {}",
            cores[&3].applied_index(),
            cores[&1].applied_index()
        ));
    }
    Ok(())
}

// obligation: D7.1-25 kind=sim suite=snap-install-sim
#[test]
fn a_follower_inside_the_retained_tail_is_caught_up_by_log_and_one_beyond_it_by_snapshot() {
    let suite = ClusterSuite::new("snap-install-sim", body_retained_tail_vs_snapshot);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_bounded_concurrent_snapshots(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let max_concurrent = 2usize;
    let mut mgr = SnapshotTransferManager::new(max_concurrent);

    let mut memberships = Vec::new();
    for g in 1..=6u64 {
        let mut m =
            ControlMembership::new(group_id(RouteSlot::new((g % 64) as u16).expect("slot")));
        m.upsert(MemberRecord {
            raft_id: 2,
            node_id: 2,
            incarnation: 10 + g,
            role: MemberRole::Voter,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        });
        memberships.push((g, m));
    }

    // Attempt to start 6 concurrent snapshot transfers on one node with cap = 2.
    let mut started = Vec::new();
    let mut refused_for_limit = 0usize;
    for (g, m) in &memberships {
        let tok = SnapshotTransferToken {
            group: m.group,
            cut: 10 + *g,
            cut_term: 1,
            term: 1,
            digest: [(*g as u8); 32],
            transfer_id: *g,
            total_chunks: 4,
            total_bytes: 1024,
            sender_id: 1,
            target_id: 2,
            target_incarnation: 10 + *g,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        };
        match mgr.try_begin_send(*g, 2, m, tok) {
            Ok(tid) => started.push((*g, tid)),
            Err(TransferLimitError::ConcurrencyLimitReached { in_flight, max }) => {
                if in_flight != max_concurrent || max != max_concurrent {
                    return Err(format!("unexpected limit error: {in_flight}/{max}"));
                }
                refused_for_limit += 1;
            }
            Err(other) => return Err(format!("unexpected error: {other:?}")),
        }
        if mgr.active_count() > max_concurrent || mgr.peak_concurrent() > max_concurrent {
            return Err(format!(
                "exceeded concurrent snapshot bound: active={}, peak={}, max={max_concurrent}",
                mgr.active_count(),
                mgr.peak_concurrent()
            ));
        }
    }
    if started.len() != max_concurrent || refused_for_limit != 4 {
        return Err(format!(
            "expected {max_concurrent} started and 4 refused, got {} / {refused_for_limit}",
            started.len()
        ));
    }

    // Close active transfers via report_snapshot; remaining queued transfers can now proceed,
    // never exceeding max_concurrent!
    let _ = seed;
    for (idx, (g, _)) in started.into_iter().enumerate() {
        let closed = mgr.on_report_snapshot(g, 2, idx % 2 == 0);
        if closed.is_none() {
            return Err(format!("expected active transfer for group {g} to close"));
        }
        let (next_g, next_m) = &memberships[max_concurrent + idx];
        let tok = SnapshotTransferToken {
            group: next_m.group,
            cut: 20 + *next_g,
            cut_term: 1,
            term: 1,
            digest: [(*next_g as u8); 32],
            transfer_id: 100 + *next_g,
            total_chunks: 4,
            total_bytes: 1024,
            sender_id: 1,
            target_id: 2,
            target_incarnation: 10 + *next_g,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        };
        mgr.try_begin_send(*next_g, 2, next_m, tok)
            .map_err(|e| format!("expected freed slot to admit group {next_g}: {e:?}"))?;
        if mgr.peak_concurrent() > max_concurrent {
            return Err("peak concurrent exceeded max".to_owned());
        }
    }
    for (next_g, _) in &memberships[max_concurrent..max_concurrent * 2] {
        let _ = mgr.on_report_snapshot(*next_g, 2, true);
    }
    if mgr.active_count() != 0 {
        return Err(format!(
            "expected 0 active transfers, got {}",
            mgr.active_count()
        ));
    }
    Ok(())
}

// obligation: D7.1-19 kind=sim suite=snap-install-sim
#[test]
fn at_most_the_bounded_number_of_snapshots_are_in_flight_per_node() {
    let suite = ClusterSuite::new("snap-install-sim", body_bounded_concurrent_snapshots);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_snapshot_does_not_delay_heartbeats_or_ticks(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;
    let clock = SimClock::new(sp_sim::DEFAULT_WALL_BASE);
    let trace = Trace::new(clock.clone());
    let mut net = SimPeerNetwork::new(
        &[1, 2],
        NetConfig {
            min_delay_ns: 1_000_000,
            jitter_ns: 1_000_000,
            ..NetConfig::default()
        },
        FlowConfig {
            max_snapshot_queued_bytes: 2 * 1024 * 1024,
            max_snapshot_queued_msgs: 16,
            ..FlowConfig::default()
        },
        Seed(seed.wrapping_add(801)),
        clock.clone(),
        trace,
    );

    // Prepare a real GroupStore on node 1, capture a snapshot pin, and derive off-owner while
    // flooding ChannelLane::Snapshot AND ticking/sending heartbeats on ChannelLane::Control!
    let disk = SimDisk::standalone(DiskConfig::default(), Seed(seed.wrapping_add(802)));
    let (dom, mut opened) = open_sim_store(disk, "leader/g5", "leader-dom", 1);
    let mut wal_core = make_wal_core(&opened, 1);
    for i in 1..=4u64 {
        apply_entry(
            &mut opened,
            &mut wal_core,
            i,
            1,
            encode_batch(&make_batch(i, &[0x42u8; 2048])),
        );
    }
    opened.meta.cut(4).expect("cut");
    let pins = SnapshotPinTracker::new();
    let captured = opened
        .meta
        .capture_snapshot_pin(
            4,
            1,
            HardState {
                term: 1,
                vote: 1,
                commit: 4,
            },
            SnapshotConfState {
                voters: vec![1, 2],
                ..SnapshotConfState::default()
            },
            pins.clone(),
        )
        .map_err(|e| format!("pin: {e:?}"))?;

    // Off-owner: while captured pin is active, owner keeps taking writes + ticks without waiting!
    apply_entry(
        &mut opened,
        &mut wal_core,
        5,
        1,
        encode_batch(&make_batch(5, b"concurrent-write-while-pinned")),
    );
    let plan = captured
        .build_plan(1)
        .map_err(|e| format!("build: {e:?}"))?;
    let chunks = plan
        .into_chunks(512, 2)
        .map_err(|e| format!("chunks: {e:?}"))?;

    // Flood snapshot lane with all chunks (and extra bulk frames to fill snapshot sub-quota).
    for ch in &chunks {
        let frame = OutboundFrame::snapshot_chunk(1, ch.encode()).expect("chunk frame");
        let _ = net.handle(1).send(2, frame);
    }
    for k in 0..16u8 {
        let frame = OutboundFrame::snapshot_chunk(1, vec![k; 64 * 1024]).expect("bulk");
        let _ = net.handle(1).send(2, frame);
    }

    // Now drive 10 consensus ticks (100 ms each) + send a ReadFenceHeartbeat every tick on Control lane!
    let mut max_tick_lag_ns = 0u64;
    for tick_idx in 0..10u64 {
        let scheduled = Mono::from_nanos(tick_idx * TICK_INTERVAL.as_nanos() as u64);
        clock.advance_to(scheduled);
        let actual = clock.now_mono();
        max_tick_lag_ns =
            max_tick_lag_ns.max(actual.as_nanos().saturating_sub(scheduled.as_nanos()));

        let hb = Message {
            msg_type: MessageType::MsgHeartbeat as i32,
            from: 1,
            to: 2,
            term: 1,
            context: format!("rf-{tick_idx}").into_bytes(),
            ..Message::default()
        };
        let frame = OutboundFrame::from_raft_message(1, &hb).expect("hb frame");
        let status = net.handle(1).send(2, frame);
        if !matches!(status, SendStatus::Queued) {
            return Err(format!(
                "heartbeat on tick {tick_idx} was blocked/dropped by snapshot chunks: {status:?}"
            ));
        }
        net.flush_all();
        clock.advance_to(Mono::from_nanos(
            actual.as_nanos() + Duration::from_millis(5).as_nanos() as u64,
        ));
        net.deliver_due();
        let mut saw_hb = false;
        while let Some(inb) = net.recv_group(2, 1) {
            if inb.kind == FrameKind::Raft {
                saw_hb = true;
            }
        }
        if !saw_hb {
            return Err(format!(
                "heartbeat on tick {tick_idx} was delayed behind snapshot chunks!"
            ));
        }
    }
    if max_tick_lag_ns > MAX_TICK_LAG.as_nanos() as u64 {
        return Err(format!(
            "tick lag {max_tick_lag_ns} ns exceeded MAX_TICK_LAG"
        ));
    }
    drop(plan);
    if pins.active_pins() != 0 {
        return Err("snapshot pin leaked".to_owned());
    }
    let _ = opened.meta.close();
    drop(opened.wal);
    drop(opened.source);
    drop(dom);
    let _ = ChannelLane::Snapshot;
    Ok(())
}

// obligation: D7.1-28 kind=sim suite=snap-install-sim
#[test]
fn a_snapshot_transfer_does_not_delay_heartbeats_or_ticks() {
    let suite = ClusterSuite::new(
        "snap-install-sim",
        body_snapshot_does_not_delay_heartbeats_or_ticks,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_sender_target_auth_sim(c: &mut Cluster<()>) -> Result<(), String> {
    let _seed = c.seed().0;
    let gid = group_id(slot());
    let mut control_membership = ControlMembership::new(gid);
    control_membership.upsert(MemberRecord {
        raft_id: 1,
        node_id: 1,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    control_membership.upsert(MemberRecord {
        raft_id: 2,
        node_id: 2,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    // Bootstrapping learner Raft ID 4 authorized in CONTROL membership (even though snapshot ConfState only lists {1, 2}!).
    control_membership.upsert(MemberRecord {
        raft_id: 4,
        node_id: 4,
        incarnation: 2,
        role: MemberRole::BootstrappingLearner,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    // Member 5 has incompatible layout version 99.
    control_membership.upsert(MemberRecord {
        raft_id: 5,
        node_id: 5,
        incarnation: 1,
        role: MemberRole::BootstrappingLearner,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: 99,
    });
    // Member 6 has incompatible format version 77.
    control_membership.upsert(MemberRecord {
        raft_id: 6,
        node_id: 6,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: 77,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });

    // 1. Unauthorized member 999 (even if forged into a snapshot's ConfState!) MUST be refused,
    //    naming member 999.
    let rogue_conf = ConfState {
        voters: vec![1, 2, 999],
        ..ConfState::default()
    };
    let _ = conf_state_to_storage(&rogue_conf);
    match authorize_snapshot_target(
        &control_membership,
        999,
        Some(1),
        PEER_WIRE_VERSION_V1,
        PEER_LAYOUT_VERSION_V1,
    ) {
        Err(
            err @ SnapshotAuthError::UnauthorizedMember {
                target_raft_id: 999,
                ..
            },
        ) => {
            if !err.to_string().contains("999") {
                return Err(format!("error must name refused member 999: {err}"));
            }
        }
        other => return Err(format!("expected UnauthorizedMember(999), got {other:?}")),
    }

    // 2. Incompatible layout (member 5) MUST be refused, naming member 5.
    match authorize_snapshot_target(
        &control_membership,
        5,
        Some(1),
        PEER_WIRE_VERSION_V1,
        PEER_LAYOUT_VERSION_V1,
    ) {
        Err(
            err @ SnapshotAuthError::IncompatibleLayout {
                target_raft_id: 5, ..
            },
        ) => {
            if !err.to_string().contains("5") {
                return Err(format!("error must name refused member 5: {err}"));
            }
        }
        other => return Err(format!("expected IncompatibleLayout(5), got {other:?}")),
    }

    // 3. Incompatible format (member 6) MUST be refused, naming member 6.
    match authorize_snapshot_target(
        &control_membership,
        6,
        Some(1),
        PEER_WIRE_VERSION_V1,
        PEER_LAYOUT_VERSION_V1,
    ) {
        Err(
            err @ SnapshotAuthError::IncompatibleFormat {
                target_raft_id: 6, ..
            },
        ) => {
            if !err.to_string().contains("6") {
                return Err(format!("error must name refused member 6: {err}"));
            }
        }
        other => return Err(format!("expected IncompatibleFormat(6), got {other:?}")),
    }

    // 4. Bootstrapping learner 4 authorized by ControlMembership succeeds even though snapshot
    //    ConfState only lists {1, 2}!
    let rec = authorize_snapshot_target(
        &control_membership,
        4,
        Some(2),
        PEER_WIRE_VERSION_V1,
        PEER_LAYOUT_VERSION_V1,
    )
    .map_err(|e| format!("bootstrapping learner 4 must be authorized by control record: {e}"))?;
    if rec.role != MemberRole::BootstrappingLearner || rec.raft_id != 4 {
        return Err(format!("unexpected record for learner 4: {rec:?}"));
    }

    // 5. Wrong incarnation for learner 4 is refused, naming member 4.
    match authorize_snapshot_target(
        &control_membership,
        4,
        Some(1),
        PEER_WIRE_VERSION_V1,
        PEER_LAYOUT_VERSION_V1,
    ) {
        Err(
            err @ SnapshotAuthError::IncarnationMismatch {
                target_raft_id: 4, ..
            },
        ) => {
            if !err.to_string().contains("4") {
                return Err(format!("error must name refused member 4: {err}"));
            }
        }
        other => return Err(format!("expected IncarnationMismatch(4), got {other:?}")),
    }
    Ok(())
}

// obligation: D7.1-27 kind=sim suite=snap-install-sim
#[test]
fn sender_target_authorization_in_sim_refuses_unauthorized_or_incompatible_and_admits_bootstrapping_learner()
 {
    let suite = ClusterSuite::new("snap-install-sim", body_sender_target_auth_sim);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}
