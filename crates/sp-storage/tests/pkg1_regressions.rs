//! Regression tests for Package 1 (`sp-storage`: C-1, M-2, C-2, H-2, H-3, H-5, H-6, M-1, M-3, M-4, M-5, M-6).

mod erase_support;
mod group_support;
mod read_support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_durablefs::{CrashPoints, Domain, DurableDisk, NoCrash, Owner};
use sp_model::{Cause, Code, Cursor, Fault, NormalizedBatch, Outcome, Receipt, Signal};
use sp_sim::{
    Clock, Completion, CompletionId, Disk, DiskConfig, DiskError, DiskResult, Seed, SimDisk,
    SimFile,
};
use sp_storage::deny::{DeletePredicate, DenyEpoch};
use sp_storage::engine::{DomainName, Engine, Readiness, UnreadyReason};
use sp_storage::erase_guard::NoGuard;
use sp_storage::group::{CutSchedule, Dispatch, GroupCore, GroupCoreConfig, GroupRt};
use sp_storage::live::SubscribeRequest;
use sp_storage::meta::{MetaError, MetaStore};
use sp_storage::residual::{FileClass, HeldReason};
use sp_storage::scan::{ReadFence, ReadSite};
use sp_storage::segment::SegmentSet;
use sp_storage::sim_suite::ProbeState;
use sp_storage::store::SharedCrash;
use sp_storage::view::{View, ViewCell};
use sp_storage::wal::{
    Action as WalAction, CoreConfig, CreateParams, GroupConfig, HardState, Input, Status, WalCore,
    WalDriver, WalEvent, WalIo, WalPaths, create as wal_create, open as wal_open,
};
use sp_storage::window::Window;

const S: u16 = 30;
const DIR: &str = "data/g30";

fn log_batch(t: &Tenant, no: u64, marker: &[u8], time_ns: i64) -> NormalizedBatch {
    batch(
        t,
        slot(S),
        no,
        no,
        vec![marked(t, slot(S), marker, no as usize, time_ns)],
    )
}

fn put_log<X>(engine: &Engine<X>, t: &Tenant, no: u64, marker: &[u8], time_ns: i64) -> Receipt
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    applied(engine.append(&ctx(), &t.scope(), &log_batch(t, no, marker, time_ns)))
}

fn tenants() -> (Tenant, Tenant) {
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    (t, dead)
}

fn populated(seed: u64) -> (Rig, Tenant, Tenant) {
    let rig = Rig::new(seed);
    let (t, dead) = tenants();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &dead, 2, DEAD, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("cut")
        .expect("something to seal");
    put_log(&engine, &dead, 3, DEAD, 30);
    put_log(&engine, &t, 4, KEEP, 40);
    engine.close().expect("closed");
    (rig, t, dead)
}

struct StarveAfterCommit {
    state: Arc<ProbeState>,
    fired: AtomicBool,
}

impl CrashPoints for StarveAfterCommit {
    fn hit(&self, point: &'static str) {
        if point == "root_committed" && !self.fired.swap(true, Ordering::SeqCst) {
            self.state.exhaust_opens_from("CURRENT", 0);
        }
    }
}

fn starved_engine(rig: &Rig, t: &Tenant, dead: &Tenant) -> Arc<E> {
    let mut config = rig.config(&[S], limits(), 2);
    config.crash = SharedCrash::new(StarveAfterCommit {
        state: rig.state.clone(),
        fired: AtomicBool::new(false),
    });
    let engine = Engine::open(config).expect("open");
    let denied = engine.deny(
        &ctx(),
        &admin(t, 1),
        &[DeletePredicate::Project {
            project: dead.project,
        }],
    );
    assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
    engine
}

fn erase_until_refused<X>(
    engine: &Engine<X>,
    t: &Tenant,
    state: &Arc<ProbeState>,
    refusals: u64,
) -> Fault
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let context = ctx();
    let stop = context.clone();
    let watched = state.clone();
    let finished = Arc::new(AtomicBool::new(false));
    let flag = finished.clone();
    let watcher = std::thread::spawn(move || {
        let started = Instant::now();
        while !flag.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(30) {
            if watched.exhaustions() >= refusals {
                stop.cancel();
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let err = engine
        .erase(&context, &admin(t, 1), &NoGuard)
        .expect_err("expected refusal");
    finished.store(true, Ordering::SeqCst);
    watcher.join().expect("watcher");
    err
}

// ---- C-1: WalCore must not give_back on Rotate(Exhausted) after Write to prior segment ----

#[test]
fn c1_wal_rotate_exhausted_after_write_latches_and_never_corrupts() {
    let unit = 4096usize;
    let mut disk = SimDisk::standalone(
        DiskConfig {
            sector_size: unit,
            ..DiskConfig::default()
        },
        Seed(801),
    );
    let paths = WalPaths::new(Path::new("wal").to_path_buf());
    let params = CreateParams {
        group: 1,
        generation: 1,
        base_index: 0,
        base_term: 0,
        hard_state: HardState::default(),
    };
    let proven = wal_create(&mut disk, &paths, &params).expect("create wal");
    let mut core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 2 * unit as u64,
        },
        &proven,
    );
    let mut driver = WalDriver::new(paths.clone(), NoCrash);

    // 3 frames of 3000B each: frames 1 & 2 fill seg-0 (8192B), frame 3 needs Rotate(1).
    let inputs: Vec<Input> = (1..=3)
        .map(|i| Input::Entry {
            index: i,
            term: 1,
            payload: vec![i as u8; 3000],
        })
        .collect();
    let (_, mut actions) = core.append(inputs).expect("append");
    let rotate_action = loop {
        assert_eq!(actions.actions.len(), 1);
        let action = actions.actions.pop().unwrap();
        if matches!(action, WalAction::Rotate { segment: 1, .. }) {
            break action;
        }
        let completion = driver.execute(&mut disk, &action);
        actions = core.on_completion(completion);
    };

    // Inject Exhausted on Rotate(1) AFTER Write(seg-0) + Sync(seg-0) already grew seg-0 to 8192B!
    let out = core.on_completion(Completion {
        id: rotate_action.id(),
        result: Err(DiskError::Exhausted),
    });
    assert!(
        matches!(out.events.as_slice(), [WalEvent::Latched(l)] if l.op == "rotate"),
        "C-1: Rotate(Exhausted) after Write(seg-0) must latch, got {:?}",
        out.events
    );
    assert!(matches!(core.status(), Status::Latched(_)));

    // Reopen must still recover cleanly (truncating uncertified seg-0 tail).
    driver.close(&mut disk);
    let rec = wal_open(&mut disk, &paths, 1, 1).expect("recover cleanly");
    assert_eq!(rec.proven.last_index, 0);
}

// ---- M-2: WalIo::execute must latch immediately on Rotate(op > 0) Exhausted ----

struct ExhaustCreateDisk {
    inner: SimDisk,
    fail_create: Arc<AtomicBool>,
}

impl Disk for ExhaustCreateDisk {
    type File = SimFile;
    fn create(&mut self, path: &Path) -> DiskResult<SimFile> {
        if self.fail_create.load(Ordering::SeqCst) {
            return Err(DiskError::Exhausted);
        }
        self.inner.create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.inner.open(path)
    }
    fn len(&self, file: SimFile) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: SimFile, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: SimFile, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: SimFile, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: SimFile) -> DiskResult<()> {
        self.inner.sync_data(file)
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

impl DurableDisk for ExhaustCreateDisk {
    fn close(&mut self, file: SimFile) {
        self.inner.close(file);
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
}

#[test]
fn m2_wal_io_execute_latches_domain_immediately_on_non_first_rotate_exhausted() {
    let fail_create = Arc::new(AtomicBool::new(false));
    let disk = ExhaustCreateDisk {
        inner: SimDisk::standalone(DiskConfig::default(), Seed(802)),
        fail_create: fail_create.clone(),
    };
    let dom = Domain::open(disk, "w").expect("domain");
    let mut wal = WalIo::open(
        dom.disk(),
        "wal",
        GroupConfig {
            group: 1,
            generation: 1,
            incarnation: 1,
            segment_bytes: 8192,
        },
    )
    .expect("wal");
    wal.create(0, 0, HardState::default()).expect("create");

    // Non-first step (op = 1) Rotate failing with Exhausted must latch inside WalIo::execute immediately!
    fail_create.store(true, Ordering::SeqCst);
    let action = WalAction::Rotate {
        id: CompletionId {
            incarnation: 1,
            group: 1,
            generation: 1,
            seq: 1,
            op: 1,
        },
        segment: 1,
    };
    let completion = wal.execute(&action).expect("execute");
    assert_eq!(completion.result, Err(DiskError::Exhausted));
    assert!(
        dom.is_latched(),
        "M-2: WalIo::execute must latch domain immediately on Rotate(op > 0) Exhausted"
    );
}

// ---- C-2: Engine::reclaim during PendingInstall must not delete live committed wal-<next>/meta-<next> ----

#[test]
fn c2_reclaim_during_pending_install_preserves_committed_generation() {
    let (rig, t, dead) = populated(803);
    let engine = starved_engine(&rig, &t, &dead);
    let refused = erase_until_refused(&engine, &t, &rig.state, 6);
    assert!(refused.retryable(), "{refused:?}");
    // Disarm descriptor exhaustion BEFORE sp-resume's 100ms sim-clock timer fires:
    // PendingInstall is still active, and reclaim can now open/list every file freely!
    rig.state.disarm_exhaustion();

    // While PendingInstall is active, reclaim MUST NOT delete wal-2 / meta-2.
    let reclaim_res = engine.reclaim(&ctx(), &NoGuard);
    assert!(
        reclaim_res.is_err(),
        "C-2: reclaim during PendingInstall must refuse retryably, not delete live generation: {reclaim_res:?}"
    );
    let fault = reclaim_res.unwrap_err();
    assert!(
        fault.retryable(),
        "expected retryable refusal, got {fault:?}"
    );

    // Reopen: committed generation 2 (wal-2/frontier) must still be intact!
    engine.close().expect("close");
    let reopened = Engine::open(rig.config(&[S], limits(), 3))
        .expect("C-2: committed generation was destroyed by reclaim during PendingInstall");
    assert_eq!(reopened.readiness(), Readiness::Ready);
    assert_eq!(
        read_bodies(&reopened, &t, i64::MIN, i64::MAX)
            .expect("read")
            .len(),
        1
    );
    reopened.close().expect("close");
}

// ---- H-2: bit-rot in sp-verify latches domain, updates readiness, stops 200Hz spin; on_cut latches on Corrupt ----

#[test]
fn h2_verify_bit_rot_makes_node_unready_stops_writes_and_stops_spinning() {
    let rig = Rig::new(804);
    let (t, _) = tenants();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("cut")
        .expect("sealed");
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(31)));
    wait_until("startup pass", || {
        engine
            .background_passes(slot(S))
            .is_some_and(|(passes, _)| passes >= 1)
    });

    // Corrupt a sealed segment.
    let victim = engine
        .residual()
        .files
        .iter()
        .find(|f| f.live && f.class == FileClass::Segment)
        .map(|f| f.path.clone())
        .expect("segment");
    rig.disk.with(|d| {
        let path = std::path::PathBuf::from(DIR).join(&victim);
        let file = d.open(&path).expect("open");
        let mut byte = [0u8; 1];
        d.read_exact_at(file, 140, &mut byte).expect("read");
        d.write_all_at(file, 140, &[byte[0] ^ 0x40]).expect("write");
        d.sync_data(file).expect("sync");
    });

    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(25 * 3600)));
    wait_until("verify fault", || {
        engine
            .background_passes(slot(S))
            .is_some_and(|(_, fault)| fault.is_some())
    });

    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(slot(S))],
            reason: UnreadyReason::Latched,
        },
        "H-2: readiness must report Unready after sp-verify bit-rot"
    );
    let write_after_rot = engine.append(&ctx(), &t.scope(), &log_batch(&t, 2, KEEP, 20));
    assert!(
        !matches!(write_after_rot, Outcome::Applied(_)),
        "H-2: node must not ACK writes after bit-rot, got {write_after_rot:?}"
    );
    // Confirm sp-verify does NOT spin on the already-faulted/latched slot across multiple 5ms ticks.
    rig.state.hold_disk_reads(true);
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(25 * 3600)));
    assert!(
        !rig.state
            .wait_blocked_disk_reads(1, Duration::from_millis(50)),
        "H-2: sp-verify kept issuing disk reads on an already-faulted slot"
    );
    rig.state.hold_disk_reads(false);
    let _ = engine.close();
}

struct MockDispatch {
    latched: bool,
}

impl Dispatch for MockDispatch {
    fn wal(&mut self, _: WalAction) {}
    fn meta(&mut self, _: CompletionId, _: Vec<sp_storage::apply::EntryRef>) {}
    fn cut(&mut self, _: u64) {}
    fn reply(&mut self, _: u64, _: Outcome<Receipt>) {}
    fn point(&mut self, _: &'static str) {}
    fn latch_domain(&mut self) {
        self.latched = true;
    }
}

#[test]
fn h2_group_rt_on_cut_latches_core_and_domain_on_corrupt_or_failed_closed() {
    for cause in [Cause::Corrupt, Cause::FailedClosed] {
        let mut disk = SimDisk::standalone(DiskConfig::default(), Seed(805));
        let paths = WalPaths::new(Path::new("wal").to_path_buf());
        let proven = wal_create(
            &mut disk,
            &paths,
            &CreateParams {
                group: 1,
                generation: 1,
                base_index: 0,
                base_term: 0,
                hard_state: HardState::default(),
            },
        )
        .expect("wal");
        let group = E::group_of(slot(S));
        let core = GroupCore::new(
            GroupCoreConfig {
                group,
                incarnation: 1,
                segment_bytes: 64 * 1024,
            },
            &proven,
            0,
        );
        let cell = Arc::new(ViewCell::new(View {
            group,
            cut: 0,
            window: Window::empty(),
            segments: Arc::new(SegmentSet::default()),
            era: 1,
        }));
        let deny = Arc::new(DenyEpoch::new());
        let mut rt = GroupRt::new(
            core,
            cell,
            Window::empty(),
            Arc::new(SegmentSet::default()),
            deny,
            Arc::new(|| true),
            CutSchedule::staggered(slot(S), 0, 10),
        );
        let mut fx = MockDispatch { latched: false };
        rt.on_cut(&mut fx, Err(Fault::from(cause)));
        assert!(
            rt.core().is_latched(),
            "H-2: GroupRt::on_cut({cause:?}) must latch GroupCore"
        );
        assert!(
            fx.latched,
            "H-2: GroupRt::on_cut({cause:?}) must call latch_domain()"
        );
    }
}

// ---- H-3: Engine::append must verify batch.policy_epoch == scope.policy_epoch() ----

#[test]
fn h3_append_rejects_forged_batch_policy_epoch_above_scope() {
    let rig = Rig::new(806);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    let denied = engine.deny(
        &ctx(),
        &admin(&t, 7),
        &[DeletePredicate::Project { project: id(9) }],
    );
    assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
    // Caller has stale Scope at epoch 1, but forges batch.policy_epoch = 7 to bypass ApplyState fence!
    let forged = NormalizedBatch {
        policy_epoch: 7,
        ..one(&t, s, 1, 0, 10, 1)
    };
    match engine.append(&ctx(), &t.scope_at(1), &forged) {
        Outcome::NotCommitted(fault) => assert_eq!(fault.code(), Code::Forbidden),
        other => panic!("H-3: stale scope forged policy_epoch=7 and got {other:?}"),
    }
    engine.close().expect("close");
}

// ---- H-5: ReadFence { allow_partial: true } must not swallow Cancelled ----

#[test]
fn h5_scan_read_fence_allow_partial_does_not_swallow_cancelled() {
    let rig = Rig::new(807);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);

    // Cancel the context WHILE scan() is waiting inside the ReadFence loop (past entry ctx.check).
    let scan_ctx = ctx();
    let cancel = scan_ctx.clone();
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        cancel.cancel();
    });
    let mut req = everything(&t);
    req.fence = ReadFence {
        min: vec![Cursor {
            group: E::group_of(s),
            index: 999,
        }],
        allow_partial: true,
        own_receipt: None,
    };
    let res = engine.scan(&scan_ctx, &t.scope(), req);
    killer.join().expect("killer");
    let err = res
        .err()
        .expect("H-5: cancelled context with allow_partial=true must fail with Cancelled");
    assert_eq!(err.code(), Code::Cancelled);
    engine.close().expect("close");
}

// ---- H-6: MetaSide::lookup / outcome must call ensure_store() ----

#[test]
fn h6_lookup_receipt_during_pending_install_is_retryable_not_closing() {
    let (rig, t, dead) = populated(808);
    let engine = starved_engine(&rig, &t, &dead);
    let b = log_batch(&t, 4, KEEP, 40);
    let refused = erase_until_refused(&engine, &t, &rig.state, 6);
    assert!(refused.retryable(), "{refused:?}");

    let err = engine
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b))
        .expect_err("lookup during PendingInstall must fail retryably");
    assert!(
        err.code() == Code::Unavailable && err.retryable(),
        "H-6: lookup_receipt during PendingInstall returned non-retryable {err:?}"
    );
    rig.state.disarm_exhaustion();
    engine.close().expect("close");
}

// ---- M-1: sp-resume 0-retry probe must not fail concurrent Engine::erase ----

#[test]
fn m1_concurrent_erase_retries_despite_sp_resume_zero_retry_probe() {
    let (rig, t, dead) = populated(809);
    let engine = starved_engine(&rig, &t, &dead);
    let refused = erase_until_refused(&engine, &t, &rig.state, 6);
    assert!(refused.retryable(), "{refused:?}");

    // Deterministic overlap: let sp-resume open CURRENT (so it blocks inside read_exact_at via hold_disk_reads),
    // while root-00000000000000000003 open is starved ONCE so sp-resume's 0-retry probe fails with Exhausted
    // right AFTER Engine::erase has registered `slot.erasing`!
    rig.state.disarm_exhaustion();
    rig.state.hold_disk_reads(true);

    // Wait a tick for sp-resume to observe `slot.unfinished == true` and schedule `due = now + 100ms`,
    // then advance the sim clock past `due` so sp-resume sends `LoopMsg::Resume`.
    std::thread::sleep(Duration::from_millis(20));
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(2)));
    assert!(
        rig.state.wait_blocked_disk_reads(1, Duration::from_secs(5)),
        "sp-resume never entered read_back"
    );

    // Arm a 1-shot Exhausted on the very next open (load_root of root-<n>) AFTER CURRENT was already opened!
    rig.state.exhaust_next_open("", 0);

    // Start Engine::erase while sp-resume is paused mid-flight inside read_back!
    let engine_bg = engine.clone();
    let t_bg = t;
    let handle = std::thread::spawn(move || engine_bg.erase(&ctx(), &admin(&t_bg, 1), &NoGuard));
    // Give Engine::erase time to set slot.erasing and send LoopMsg::Erase.
    std::thread::sleep(Duration::from_millis(30));

    // Release sp-resume: it hits the 1-shot Exhausted on root-<n>, failing its 0-retry probe!
    // Without the M-1 fix, finish_erase hands that 0-retry Exhausted straight to Engine::erase!
    rig.state.hold_disk_reads(false);
    let report = handle
        .join()
        .expect("erase thread")
        .expect("M-1: concurrent Engine::erase failed due to sp-resume 0-retry probe");
    assert!(report.complete, "{report:?}");
    engine.close().expect("close");
}

// ---- M-3: Scan::next_page rolls back pin.bytes on Timeout & ReadFence checks env.closing ----

#[test]
fn m3_scan_next_page_rolls_back_pin_bytes_on_timeout() {
    let rig = Rig::new(810);
    let t = Tenant::new();
    let s = slot(S);
    let b = batch(&t, s, 1, 1, vec![log_record(&t, s, 0, 10, &[b'a'; 120])]);
    let payload_len = sp_storage::entry::encode_batch(&b).len() as u64;
    // Enough for 1 full read of the batch, strictly less than 2x if Timeout fails to roll back pin.bytes!
    let lim = sp_storage::scan::ReadLimits {
        page_rows: 1,
        pin_max_bytes: payload_len + payload_len / 2,
        ..sp_storage::scan::ReadLimits::default()
    };
    let engine = open_reads(&rig, &[S], lim, 1);
    applied(engine.append(&ctx(), &t.scope(), &b));

    let mut scan = engine
        .scan(
            &ctx(),
            &t.scope(),
            request_of(vec![t.project], Signal::Log, i64::MIN, i64::MAX),
        )
        .expect("scan");
    let scan_id = scan.id();
    let clock = rig.clock.clone();
    let fired = Arc::new(AtomicBool::new(false));
    let fired_c = fired.clone();
    engine.set_read_hook(Some(Arc::new(move |site| {
        if site == (ReadSite::BeforeHandoff { scan: scan_id })
            && !fired_c.swap(true, Ordering::SeqCst)
        {
            clock.advance_to(clock.now_mono().plus(Duration::from_secs(5)));
        }
    })));

    let short = ctx().child(&*rig.clock, Duration::from_secs(1));
    let err = scan.next_page(&short).expect_err("timeout expected");
    assert_eq!(err.code(), Code::Timeout, "{err:?}");

    // Retry with fresh ctx: if pin.bytes was NOT rolled back, 120+120 > 200 triggers Expired!
    let page = scan
        .next_page(&ctx())
        .expect("M-3: retry after Timeout must not fail with pin_max_bytes Expired")
        .expect("page");
    assert_eq!(page.len(), 1);
    engine.close().expect("close");
}

#[test]
fn m3_scan_read_fence_stops_promptly_on_engine_close() {
    let rig = Rig::new(811);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);

    let eng = engine.clone();
    let t_bg = t;
    let (tx, rx) = std::sync::mpsc::channel();
    let scan_ctx = ctx();
    let cancel_on_fail = scan_ctx.clone();
    let scan_thread = std::thread::spawn(move || {
        let mut req = everything(&t_bg);
        req.fence = ReadFence {
            min: vec![Cursor {
                group: E::group_of(s),
                index: 999,
            }],
            allow_partial: false,
            own_receipt: None,
        };
        let _ = tx.send(eng.scan(&scan_ctx, &t_bg.scope(), req).err());
    });
    std::thread::sleep(Duration::from_millis(30));
    engine.close().expect("close");
    let got = rx.recv_timeout(Duration::from_secs(2));
    if got.is_err() {
        cancel_on_fail.cancel();
        let _ = scan_thread.join();
        panic!("M-3: scan ReadFence hung after engine.close()");
    }
    let _ = scan_thread.join();
    let err = got.unwrap().expect("scan should fail with Closing");
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(err.detail(), "closing");
}

// ---- M-4: Feed::advance cleans staged & calls end() on terminal error, and checks closing ----

#[test]
fn m4_feed_terminal_error_releases_pin_and_live_slot() {
    let rig = Rig::new(812);
    let t = Tenant::new();
    let s = slot(S);
    let lim = sp_storage::scan::ReadLimits {
        live_slots: 1,
        ..sp_storage::scan::ReadLimits::default()
    };
    let engine = open_reads(&rig, &[S], lim, 1);
    put_log(&engine, &t, 1, KEEP, 10);
    engine.cut_now(&ctx(), s).expect("cut").expect("sealed");

    // Corrupt the sealed segment on disk so Feed::fill returns Corrupt.
    let victim = engine
        .residual()
        .files
        .iter()
        .find(|f| f.live && f.class == FileClass::Segment)
        .map(|f| f.path.clone())
        .expect("segment");
    rig.disk.with(|d| {
        let path = std::path::PathBuf::from(DIR).join(&victim);
        let file = d.open(&path).expect("open");
        let mut byte = [0u8; 1];
        d.read_exact_at(file, 140, &mut byte).expect("read");
        d.write_all_at(file, 140, &[byte[0] ^ 0x40]).expect("write");
        d.sync_data(file).expect("sync");
    });

    let req = SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Log,
        selectors: Vec::new(),
        after: vec![Cursor {
            group: E::group_of(s),
            index: 0,
        }],
    };
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), req.clone())
        .expect("subscribe");
    let err = feed
        .next_item(&ctx())
        .expect_err("corrupt segment must fail feed");
    assert_eq!(err.code(), Code::Corrupt, "{err:?}");

    // Even BEFORE dropping `feed`, staged pin and live slot must have been released!
    assert_eq!(
        engine.open_pins(),
        0,
        "M-4: terminal feed error leaked PinCount"
    );
    // Because live_slots == 1, subscribing again succeeds only if the slot was released.
    let feed2 = engine
        .subscribe(&ctx(), &t.scope(), req)
        .expect("M-4: terminal feed error leaked live_slots");
    drop(feed2);
    drop(feed);
    engine.close().expect("close");
}

// ---- M-5: unknown file in superseded gen-<n>/ must be live=false, HeldReason::Unknown, complete=false ----

#[test]
fn m5_unknown_file_in_superseded_gen_dir_is_not_live_and_prevents_complete() {
    let rig = Rig::new(813);
    let (t, dead) = tenants();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("cut")
        .expect("sealed");
    put_log(&engine, &t, 2, KEEP, 20);
    let denied = engine.deny(
        &ctx(),
        &admin(&t, 1),
        &[DeletePredicate::Project {
            project: dead.project,
        }],
    );
    assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erase");
    assert!(report.complete, "{report:?}");

    // Plant an unknown file in the superseded gen-00000000000000000002 directory (from the cut above).
    let stray_rel = "gen-00000000000000000002/stray.tmp";
    rig.disk.with(|d| {
        let full = std::path::PathBuf::from(DIR).join(stray_rel);
        let f = d.create(&full).expect("create stray");
        d.write_all_at(f, 0, b"stray").expect("write");
        d.sync_data(f).expect("sync");
    });

    let residual = engine.residual();
    let stray = residual
        .files
        .iter()
        .find(|f| f.path == stray_rel)
        .unwrap_or_else(|| panic!("{stray_rel} missing from residual: {:?}", residual.files));
    assert_eq!(stray.class, FileClass::Other);
    assert!(
        !stray.live,
        "M-5: unknown file in superseded gen-<n>/ must not be live=true: {stray:?}"
    );
    assert_eq!(stray.held, vec![HeldReason::Unknown]);

    let reclaimed = engine.reclaim(&ctx(), &NoGuard).expect("reclaim");
    assert!(
        !reclaimed.complete,
        "M-5: reclaim must report complete=false when superseded gen-<n>/ holds unknown file"
    );
    assert!(reclaimed.held.iter().any(|f| f.path == stray_rel));
    engine.close().expect("close");
}

// ---- M-6: MetaStore restart barrier Exhausted on sync_data must NOT return retryable Exhausted ----

struct ExhaustSyncDataDisk {
    inner: SimDisk,
    fail_on_call: Arc<std::sync::atomic::AtomicU64>,
    calls: Arc<std::sync::atomic::AtomicU64>,
}

impl Disk for ExhaustSyncDataDisk {
    type File = SimFile;
    fn create(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.inner.create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.inner.open(path)
    }
    fn len(&self, file: SimFile) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: SimFile, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: SimFile, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: SimFile, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: SimFile) -> DiskResult<()> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == self.fail_on_call.load(Ordering::SeqCst) {
            return Err(DiskError::Exhausted);
        }
        self.inner.sync_data(file)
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

impl DurableDisk for ExhaustSyncDataDisk {
    fn close(&mut self, file: SimFile) {
        self.inner.close(file);
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
}

#[test]
fn m6_meta_restart_barrier_sync_data_exhausted_does_not_return_retryable_exhausted() {
    // First find how many sync_data calls a clean reopen makes (the last one is the restart barrier!).
    let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let fail_on_call = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let disk = ExhaustSyncDataDisk {
        inner: SimDisk::standalone(DiskConfig::default(), Seed(814)),
        fail_on_call: fail_on_call.clone(),
        calls: calls.clone(),
    };
    let dom = Domain::open(disk, "w").expect("domain");
    let store = MetaStore::open(dom.disk(), "meta").expect("create meta");
    store.close().expect("close meta");
    let before = calls.load(Ordering::SeqCst);
    let store2 = MetaStore::open(dom.disk(), "meta").expect("reopen meta");
    let barrier_call = calls.load(Ordering::SeqCst) - 1;
    assert!(
        barrier_call >= before,
        "expected at least 1 sync_data on reopen"
    );
    store2.close().expect("close meta2");

    // Reopen again, failing the exact last sync_data call (which is sync_barrier's disk.sync_data)!
    let count_delta = barrier_call - before;
    let next_target = calls.load(Ordering::SeqCst) + count_delta;
    fail_on_call.store(next_target, Ordering::SeqCst);
    let err = MetaStore::open(dom.disk(), "meta")
        .err()
        .expect("expected barrier failure");
    assert!(
        dom.is_latched(),
        "domain must be latched after sync_data error"
    );
    assert!(
        !matches!(err, MetaError::Exhausted),
        "M-6: latched domain during restart barrier must NOT return retryable MetaError::Exhausted, got {err:?}"
    );
}

// ---- Review Round 2 regressions (Bug A/B/E + C-2 full lifecycle) ----

type ProbeInner = sp_storage::sim_suite::Probe<sp_storage::sim_suite::SharedDisk<SimDisk>>;
type ProbeHandle = <ProbeInner as Disk>::File;

struct HookEngineDisk {
    inner: ProbeInner,
    fail_sync_dir_exhausted: Arc<AtomicBool>,
}

impl Disk for HookEngineDisk {
    type File = ProbeHandle;
    fn create(&mut self, path: &Path) -> DiskResult<ProbeHandle> {
        self.inner.create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<ProbeHandle> {
        self.inner.open(path)
    }
    fn len(&self, file: ProbeHandle) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: ProbeHandle, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: ProbeHandle, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: ProbeHandle, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: ProbeHandle) -> DiskResult<()> {
        self.inner.sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        if self.fail_sync_dir_exhausted.load(Ordering::SeqCst) {
            return Err(DiskError::Exhausted);
        }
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

impl DurableDisk for HookEngineDisk {
    fn close(&mut self, file: ProbeHandle) {
        self.inner.close(file);
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
}

#[test]
fn review_bug_e_cut_sync_dir_exhausted_returns_non_retryable_latched() {
    let rig = Rig::new(820);
    let fail_sync_dir = Arc::new(AtomicBool::new(false));
    let disk = rig.disk.clone();
    let state = rig.state.clone();
    let fsd = fail_sync_dir.clone();
    let config = sp_storage::engine::EngineConfig {
        dir: "data".to_owned(),
        disks: Box::new(move |_| HookEngineDisk {
            inner: probe(&disk, &state),
            fail_sync_dir_exhausted: fsd.clone(),
        }),
        clock: rig.clock.clone(),
        slots: vec![slot(S)],
        limits: limits(),
        incarnation: 1,
        crash: SharedCrash::none(),
        reads: sp_storage::scan::ReadLimits::default(),
        erase_guard: Arc::new(NoGuard),
        on_reply: None,
    };
    let engine = Engine::open(config).expect("open");
    let (t, _) = tenants();
    put_log(&engine, &t, 1, KEEP, 10);

    // Fail sync_dir with Exhausted during cut_now: GenerationRoot latches the domain!
    fail_sync_dir.store(true, Ordering::SeqCst);
    let err = engine
        .cut_now(&ctx(), slot(S))
        .expect_err("cut_now must fail when sync_dir fails");
    fail_sync_dir.store(false, Ordering::SeqCst);

    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(slot(S))],
            reason: UnreadyReason::Latched,
        },
        "domain must be latched after post-mutation sync_dir Exhausted"
    );
    assert!(
        !err.retryable(),
        "Bug E: cut_now returned retryable {err:?} even though domain is already latched"
    );
    // Subsequent cut_now must also observe GroupCore latched (not retryable / Ok(None)).
    let second = engine.cut_now(&ctx(), slot(S));
    assert!(
        matches!(second, Err(f) if !f.retryable()),
        "Bug E: GroupCore must have latched on_cut, got {second:?}"
    );
    let _ = engine.close();
}

#[test]
fn review_bug_a_and_b_concurrent_resume_serializes_with_reclaim_and_close() {
    // 1. Concurrent Engine::reclaim() while sp-resume is mid-flight waits for finish_resume to
    // reinstall the view and register retired leases before reclaiming old files.
    let (rig, t, dead) = populated(821);
    let engine = starved_engine(&rig, &t, &dead);
    let refused = erase_until_refused(&engine, &t, &rig.state, 6);
    assert!(refused.retryable(), "{refused:?}");

    rig.state.disarm_exhaustion();
    rig.state.hold_disk_reads(true);
    std::thread::sleep(Duration::from_millis(20));
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(2)));
    assert!(
        rig.state.wait_blocked_disk_reads(1, Duration::from_secs(5)),
        "sp-resume never entered read_back"
    );

    let eng_reclaim = engine.clone();
    let reclaim_thread = std::thread::spawn(move || eng_reclaim.reclaim(&ctx(), &NoGuard));
    std::thread::sleep(Duration::from_millis(30));
    // Release sp-resume so it finishes install, reinstalls view & retired leases, then reclaim runs.
    rig.state.hold_disk_reads(false);
    let report = reclaim_thread
        .join()
        .expect("reclaim thread")
        .expect("reclaim after concurrent sp-resume should succeed");
    assert!(report.complete, "{report:?}");
    engine.close().expect("close");

    // 2. Concurrent Engine::close() while sp-resume is mid-flight waits cleanly for finish_resume.
    let (rig2, t2, dead2) = populated(823);
    let engine2 = starved_engine(&rig2, &t2, &dead2);
    let refused2 = erase_until_refused(&engine2, &t2, &rig2.state, 6);
    assert!(refused2.retryable(), "{refused2:?}");

    rig2.state.disarm_exhaustion();
    rig2.state.hold_disk_reads(true);
    std::thread::sleep(Duration::from_millis(20));
    rig2.clock
        .advance_to(rig2.clock.now_mono().plus(Duration::from_secs(2)));
    assert!(
        rig2.state
            .wait_blocked_disk_reads(1, Duration::from_secs(5)),
        "sp-resume never entered read_back"
    );

    let eng_close = engine2.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let close_thread = std::thread::spawn(move || {
        let _ = tx.send(eng_close.close());
    });
    // While sp-resume is still blocked in read_back, close() must wait (not return prematurely).
    assert!(
        rx.recv_timeout(Duration::from_millis(40)).is_err(),
        "Engine::close() returned while sp-resume was still in flight"
    );
    rig2.state.hold_disk_reads(false);
    let close_res = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("Engine::close() hung after sp-resume unblocked");
    let _ = close_thread.join();
    close_res.expect("close after sp-resume must succeed");
}

#[test]
fn review_c2_full_lifecycle_pending_then_resume_then_reclaim_old_keeps_new() {
    let (rig, t, dead) = populated(822);
    let engine = starved_engine(&rig, &t, &dead);
    let refused = erase_until_refused(&engine, &t, &rig.state, 6);
    assert!(refused.retryable(), "{refused:?}");
    rig.state.disarm_exhaustion();

    // 1. While PendingInstall is active, reclaim refuses retryably.
    let err = engine
        .reclaim(&ctx(), &NoGuard)
        .expect_err("reclaim must refuse while PendingInstall is active");
    assert!(err.retryable(), "{err:?}");

    // 2. Let sp-resume complete the pending install.
    std::thread::sleep(Duration::from_millis(20));
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(2)));
    wait_until("reclaim succeeds after sp-resume finishes install", || {
        engine.reclaim(&ctx(), &NoGuard).is_ok()
    });

    // 3. Reclaim now removes superseded wal-1/meta-1 while keeping live wal-2/meta-2 intact!
    let residual = engine.residual();
    assert!(
        residual
            .files
            .iter()
            .any(|f| f.live && f.path.starts_with("wal-2/")),
        "live wal-2 must be preserved: {:?}",
        residual.files
    );
    assert!(
        residual
            .files
            .iter()
            .any(|f| f.live && f.path.starts_with("meta-2/")),
        "live meta-2 must be preserved: {:?}",
        residual.files
    );
    assert!(
        !residual.files.iter().any(|f| f.path.starts_with("wal-1/")),
        "superseded wal-1 should be reclaimed: {:?}",
        residual.files
    );
    assert!(
        !residual.files.iter().any(|f| f.path.starts_with("meta-1/")),
        "superseded meta-1 should be reclaimed: {:?}",
        residual.files
    );

    // 4. Restarting on the reclaimed domain serves surviving data cleanly.
    engine.close().expect("close");
    let reopened = Engine::open(rig.config(&[S], limits(), 3)).expect("reopen");
    assert_eq!(reopened.readiness(), Readiness::Ready);
    assert_eq!(
        read_bodies(&reopened, &t, i64::MIN, i64::MAX)
            .expect("read")
            .len(),
        1
    );
    reopened.close().expect("close");
}
