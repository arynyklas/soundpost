//! The deny fence on immutable views (Task 1.7; design section 12, contract C12, rows `D12-3`, `D12-4`, `D12-13`, `D4-6`
//! and `I-meta-17`): a deny commits through the group owner and publishes its epoch before it reports success, and every
//! handoff (a scan page, a live delivery, a receipt lookup) checks the published epoch and the scope at the moment of
//! the handoff, after the page is built.

#![allow(clippy::type_complexity)]

mod group_support;
mod read_support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use group_support::*;
use read_support::*;
use sp_auth::PolicyEpoch;
use sp_model::{Cause, Code, Cursor, Fault, Outcome, RouteSlot, Signal, Value};
use sp_sim::{CrashPolicy, Rng, Suite, World, sim};
use sp_storage::deny::{DeletePredicate, DenyCursor, DenyEpoch, fence_payload};
use sp_storage::group::OpMeta;
use sp_storage::live::SubscribeRequest;
use sp_storage::meta::OutcomeKind;
use sp_storage::receipt::fence_lookup;
use sp_storage::scan::{ReadLimits, ReadSite};
use sp_storage::sim_suite::{ProbeState, SharedDisk, SimEvent, SimGroup, SimGroupConfig};

struct Fixture {
    rig: Rig,
    t: Tenant,
    engine: Arc<E>,
    s1: RouteSlot,
    s2: RouteSlot,
}

/// Six rows of the tenant's project, times 10 to 60 with the values 1 to 6, alternating between two groups.
fn fixture(seed: u64, page_rows: usize) -> Fixture {
    let rig = Rig::new(seed);
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    let reads = ReadLimits {
        page_rows,
        ..ReadLimits::default()
    };
    let engine = open_reads(&rig, &[30, 31], reads, 1);
    for (no, (s, time)) in [(s1, 10), (s2, 20), (s1, 30), (s2, 40), (s1, 50), (s2, 60)]
        .into_iter()
        .enumerate()
    {
        put(&engine, &t, s, no as u64 + 1, 0, time, no as u64 + 1);
    }
    Fixture {
        rig,
        t,
        engine,
        s1,
        s2,
    }
}

/// Hides the rows at times 20, 30 and 40 (values 2, 3 and 4).
fn middle(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Range {
        project: t.project,
        signal: Signal::Metric,
        start_ns: 20,
        end_ns: 50,
    }
}

fn committed(outcome: Outcome<DenyCursor>) -> DenyCursor {
    match outcome {
        Outcome::Applied(cursor) => cursor,
        other => panic!("the deny was answered {other:?}"),
    }
}

fn follow(f: &Fixture) -> SubscribeRequest {
    SubscribeRequest {
        projects: vec![f.t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        // from the first commit of each group
        after: [f.s1, f.s2]
            .into_iter()
            .map(|s| Cursor {
                group: E::group_of(s),
                index: 0,
            })
            .collect(),
    }
}

// obligation: D12-3
#[test]
fn a_deny_committed_before_a_page_release_hides_its_rows() {
    // 1. before the scan starts
    let f = fixture(60, 2);
    committed(f.engine.deny(&ctx(), &admin(&f.t, 2), &[middle(&f.t)]));
    let mut scan = f
        .engine
        .scan(&ctx(), &f.t.scope_at(2), everything(&f.t))
        .expect("scan");
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1, 5, 6]);
    f.engine.close().expect("close");

    // 2. between pages: the first page was handed over before the deny, none of the rest may hold a hidden row
    let f = fixture(61, 2);
    let scope = f.t.scope_at(2);
    let mut scan = f
        .engine
        .scan(&ctx(), &scope, everything(&f.t))
        .expect("scan");
    let before: Vec<u64> = {
        let page = scan.next_page(&ctx()).expect("a page").expect("rows");
        rows_of(&page).iter().map(|r| r.value).collect()
    };
    assert_eq!(before, [1, 2]);
    committed(f.engine.deny(&ctx(), &admin(&f.t, 2), &[middle(&f.t)]));
    assert_eq!(values_of(&drain(&mut scan).expect("the rest")), [5, 6]);
    f.engine.close().expect("close");

    // 3. after the page was built and before it is handed over (the check is at the handoff, not at the build)
    let f = fixture(62, 2);
    let scope = f.t.scope_at(2);
    let mut scan = f
        .engine
        .scan(&ctx(), &scope, everything(&f.t))
        .expect("scan");
    let id = scan.id();
    let built = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    f.engine.set_read_hook(Some(Arc::new({
        let (built, release) = (built.clone(), release.clone());
        move |site| {
            if site == (ReadSite::BeforeHandoff { scan: id }) {
                built.store(true, Ordering::SeqCst);
                wait_until("the deny", || release.load(Ordering::SeqCst));
            }
        }
    })));
    let reader = thread::spawn(move || {
        let page = scan.next_page(&ctx()).expect("a page").expect("rows");
        rows_of(&page).iter().map(|r| r.value).collect::<Vec<_>>()
    });
    wait_until("the page to be built", || built.load(Ordering::SeqCst));
    committed(f.engine.deny(&ctx(), &admin(&f.t, 2), &[middle(&f.t)]));
    release.store(true, Ordering::SeqCst);
    // the built page held the rows at 10 and 20; the row at 20 was denied before the handoff
    assert_eq!(reader.join().expect("the reader"), [1]);
    f.engine.set_read_hook(None);
    f.engine.close().expect("close");

    // 4. during a live walk: what the feed handed over before the deny stays handed over; what it has not may not hold
    // a hidden row, and every kept row comes exactly once
    let f = fixture(63, 2);
    let scope = f.t.scope_at(2);
    let mut feed = f
        .engine
        .subscribe(&ctx(), &scope, follow(&f))
        .expect("feed");
    let first = match poll(&mut feed, &f.rig) {
        Polled::Rows(d) => d.rows,
        other => panic!("the first item was {other:?}"),
    };
    committed(f.engine.deny(&ctx(), &admin(&f.t, 2), &[middle(&f.t)]));
    let after = ready_rows(&mut feed, &f.rig);
    let hidden = [2u64, 3, 4];
    assert!(
        after.iter().all(|r| !hidden.contains(&r.value)),
        "a denied row was delivered after the deny: {after:?}"
    );
    let mut every: Vec<u64> = first.iter().chain(&after).map(|r| r.value).collect();
    every.sort_unstable();
    every.dedup();
    assert_eq!(
        first.len() + after.len(),
        every.len(),
        "a row came twice: {first:?} {after:?}"
    );
    for kept in [1u64, 5, 6] {
        assert!(every.contains(&kept), "the kept row {kept} never came");
    }
    f.engine.close().expect("close");

    // a retired project is the final denial: the scan and the feed fail typed, they do not end as if complete
    let f = fixture(64, 2);
    let scope = f.t.scope_at(2);
    let mut scan = f
        .engine
        .scan(&ctx(), &scope, everything(&f.t))
        .expect("scan");
    let mut feed = f
        .engine
        .subscribe(&ctx(), &scope, follow(&f))
        .expect("feed");
    committed(f.engine.deny(
        &ctx(),
        &admin(&f.t, 2),
        &[DeletePredicate::Project {
            project: f.t.project,
        }],
    ));
    assert_eq!(
        scan.next_page(&ctx())
            .expect_err("a retired project")
            .code(),
        Code::Forbidden
    );
    assert!(matches!(poll(&mut feed, &f.rig), Polled::Revoked));
    // and a scan that starts after it is refused the same way
    let late = f.engine.scan(&ctx(), &scope, everything(&f.t));
    assert_eq!(late.err().expect("refused").code(), Code::Forbidden);
    f.engine.close().expect("close");
}

// obligation: D12-3, D12-4
#[test]
fn a_deny_is_published_before_it_reports_success_and_survives_a_restart() {
    let rig = Rig::new(65);
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    let engine = rig.open(&[30, 31], limits(), 1);
    put(&engine, &t, s1, 1, 0, 10, 1);
    put(&engine, &t, s2, 2, 0, 20, 2);
    let done = committed(engine.deny(
        &ctx(),
        &admin(&t, 2),
        &[DeletePredicate::Project { project: t.project }],
    ));
    // one fence for each open group, at a cursor of that group
    assert_eq!(done.org, t.org);
    assert_eq!(done.policy_epoch, PolicyEpoch::new(2));
    let groups: Vec<_> = done.fences.iter().map(|c| c.group).collect();
    assert_eq!(groups, [E::group_of(s1), E::group_of(s2)]);
    assert!(done.fences.iter().all(|c| c.index >= 2));
    // the epoch is published in every group before the deny reported success
    for s in [s1, s2] {
        let set = engine.deny_set(s).expect("an open slot");
        assert!(set.denies_project(t.org, t.project), "slot {s:?}");
        assert!(!set.denies_project(t.org, id(9)));
    }
    // a write to the project is refused, a write to another project is not
    let refused = engine.append(&ctx(), &t.scope(), &one(&t, s1, 3, 0, 30, 3));
    assert!(matches!(refused, Outcome::NotCommitted(f) if f.code() == Code::Forbidden));
    let other = Tenant {
        project: id(9),
        ..t
    };
    let mut other_batch = one(&other, s1, 4, 0, 40, 4);
    other_batch.policy_epoch = 2;
    applied(engine.append(&ctx(), &other.scope_at(2), &other_batch));
    engine.close().expect("close");

    // a restart: the fence is replayed before the engine opens, so intake never sees a gap
    let engine = rig.open(&[30, 31], limits(), 2);
    for s in [s1, s2] {
        assert!(
            engine
                .deny_set(s)
                .expect("an open slot")
                .denies_project(t.org, t.project)
        );
    }
    let refused = engine.append(&ctx(), &t.scope(), &one(&t, s1, 3, 0, 30, 3));
    assert!(matches!(refused, Outcome::NotCommitted(f) if f.code() == Code::Forbidden));
    let refused = engine
        .scan(&ctx(), &t.scope_at(2), everything(&t))
        .err()
        .expect("a retired project is refused after a restart");
    assert_eq!(refused.code(), Code::Forbidden);
    engine.close().expect("close");
}

// obligation: D12-4
#[test]
fn after_a_fence_a_matching_write_is_rejected_and_the_rest_are_admitted_under_the_new_epoch() {
    let f = fixture(66, 1024);
    let (t, s1, s2) = (f.t, f.s1, f.s2);
    committed(f.engine.deny(&ctx(), &admin(&t, 2), &[middle(&t)]));
    let scope = t.scope_at(2);
    // a write inside the denied range is rejected, ordered and durably (never an ACK, no receipt)
    let mut inside = one(&t, s1, 7, 0, 35, 70);
    inside.policy_epoch = 2;
    match f.engine.append(&ctx(), &scope, &inside) {
        Outcome::AppliedRejected(fault) => assert_eq!(fault.code(), Code::Forbidden),
        other => panic!("a write inside the denied range was answered {other:?}"),
    }
    assert_eq!(
        f.engine
            .lookup_receipt(&ctx(), &scope, &request(&t, &inside))
            .expect_err("no receipt")
            .code(),
        Code::NotFound
    );
    // the same again: the same answer
    assert!(matches!(
        f.engine.append(&ctx(), &scope, &inside),
        Outcome::AppliedRejected(_)
    ));
    // outside the range, in the same project, and in another project: admitted
    let mut outside = one(&t, s2, 8, 0, 55, 80);
    outside.policy_epoch = 2;
    applied(f.engine.append(&ctx(), &scope, &outside));
    let other = Tenant {
        project: id(9),
        ..t
    };
    let mut other_batch = one(&other, s1, 9, 0, 35, 90);
    other_batch.policy_epoch = 2;
    applied(f.engine.append(&ctx(), &other.scope_at(2), &other_batch));
    // the row written before the fence is hidden, its receipt is still the original (it lives until its dedup_until)
    let mut scan = f.engine.scan(&ctx(), &scope, everything(&t)).expect("scan");
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1, 5, 80, 6]);
    let before = one(&t, s1, 3, 0, 30, 3);
    let receipt = f
        .engine
        .lookup_receipt(&ctx(), &scope, &request(&t, &before))
        .expect("the receipt of a write the fence hid");
    assert_eq!(receipt.batch_id, before.batch);
    f.engine.close().expect("close");
}

// obligation: I-meta-17
#[test]
fn a_receipt_lookup_is_fenced_like_a_release() {
    // the fence itself: the domain first, then the published deny epoch, then the cursor the published view covers
    let latched = Fault::from(Cause::Latched);
    assert!(fence_lookup(Ok(()), false, 5, 5).is_ok());
    assert!(fence_lookup(Ok(()), false, 5, 9).is_ok());
    assert_eq!(
        fence_lookup(Ok(()), false, 6, 5)
            .expect_err("not covered")
            .code(),
        Code::Stale
    );
    assert_eq!(
        fence_lookup(Ok(()), true, 5, 5).expect_err("denied").code(),
        Code::Forbidden
    );
    assert_eq!(
        fence_lookup(Err(latched), true, 6, 5).expect_err("latched"),
        latched
    );

    // the lookup of an engine
    let f = fixture(67, 1024);
    let (t, s1) = (f.t, f.s1);
    let scope = t.scope_at(2);
    let b = one(&t, s1, 1, 0, 10, 1);
    assert!(
        f.engine
            .lookup_receipt(&ctx(), &scope, &request(&t, &b))
            .is_ok()
    );

    // the receipt is read, then a deny commits, then the answer is due: the answer is the refusal
    let read = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    f.engine.set_read_hook(Some(Arc::new({
        let (read, release) = (read.clone(), release.clone());
        move |site| {
            if let ReadSite::ReceiptRead { .. } = site {
                read.store(true, Ordering::SeqCst);
                wait_until("the deny", || release.load(Ordering::SeqCst));
            }
        }
    })));
    let asker = {
        let (engine, scope, req) = (f.engine.clone(), scope.clone(), request(&t, &b));
        thread::spawn(move || engine.lookup_receipt(&ctx(), &scope, &req))
    };
    wait_until("the receipt to be read", || read.load(Ordering::SeqCst));
    committed(f.engine.deny(
        &ctx(),
        &admin(&t, 2),
        &[DeletePredicate::Project { project: t.project }],
    ));
    release.store(true, Ordering::SeqCst);
    let fault = asker
        .join()
        .expect("the asker")
        .expect_err("a receipt was returned after the deny");
    assert_eq!(fault.code(), Code::Forbidden);
    f.engine.set_read_hook(None);
    // and it stays refused
    assert_eq!(
        f.engine
            .lookup_receipt(&ctx(), &scope, &request(&t, &b))
            .expect_err("denied")
            .code(),
        Code::Forbidden
    );
    f.engine.close().expect("close");
}

// obligation: D4-6
#[test]
fn a_scope_of_an_older_policy_epoch_is_refused_at_the_handoff_though_its_page_is_built() {
    let f = fixture(68, 2);
    let (t, s1) = (f.t, f.s1);
    let old = t.scope_at(1);
    let mut scan = f.engine.scan(&ctx(), &old, everything(&t)).expect("scan");
    // a pinned state is bound to the organization, the visibility fingerprint and the epoch together
    let binding = scan.binding().clone();
    assert_eq!(binding.org, t.org);
    assert_eq!(binding.fingerprint, old.fingerprint());
    assert_eq!(binding.policy_epoch, PolicyEpoch::new(1));
    assert_ne!(
        binding.fingerprint,
        t.scope_without_grant().fingerprint(),
        "the visibility fingerprint tells scopes apart"
    );
    let mut feed = f
        .engine
        .subscribe(&ctx(), &old, follow_of(&t, s1))
        .expect("feed");
    assert_eq!(feed.binding(), &binding);

    // the page is built; before it is handed over the organization's policy moves to epoch 2 (a fence of another project)
    let scan_id = scan.id();
    let built = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    f.engine.set_read_hook(Some(Arc::new({
        let (built, release) = (built.clone(), release.clone());
        move |site| {
            if site == (ReadSite::BeforeHandoff { scan: scan_id }) {
                built.store(true, Ordering::SeqCst);
                wait_until("the policy change", || release.load(Ordering::SeqCst));
            }
        }
    })));
    let reader = thread::spawn(move || scan.next_page(&ctx()).map(|p| p.map(|p| p.len())));
    wait_until("the page to be built", || built.load(Ordering::SeqCst));
    committed(f.engine.deny(
        &ctx(),
        &admin(&t, 2),
        &[DeletePredicate::Project { project: id(9) }],
    ));
    release.store(true, Ordering::SeqCst);
    let fault = reader
        .join()
        .expect("the reader")
        .expect_err("a retained scope of an older epoch was served a built page");
    assert_eq!(fault.code(), Code::Forbidden);
    f.engine.set_read_hook(None);

    // the live feed of the retained scope is revoked, and a retained scope is refused afresh
    assert!(matches!(poll(&mut feed, &f.rig), Polled::Revoked));
    assert_eq!(
        f.engine
            .scan(&ctx(), &old, everything(&t))
            .err()
            .expect("refused")
            .code(),
        Code::Forbidden
    );
    // a scope of the current epoch, and one of a newer epoch the node has not been told of, are served
    for epoch in [2, 3] {
        let mut scan = f
            .engine
            .scan(&ctx(), &t.scope_at(epoch), everything(&t))
            .expect("a current scope");
        assert_eq!(drain(&mut scan).expect("rows").len(), 6);
    }
    f.engine.close().expect("close");
}

fn follow_of(t: &Tenant, s: RouteSlot) -> SubscribeRequest {
    SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        after: vec![Cursor {
            group: E::group_of(s),
            index: 0,
        }],
    }
}

// obligation: I-meta-17
#[test]
fn a_deny_that_cannot_commit_in_every_group_is_not_reported_as_done() {
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    let project = [DeletePredicate::Project { project: t.project }];

    // the control: with both groups healthy the same deny commits, one fence in each
    let rig = Rig::new(68);
    let engine = rig.open(&[30, 31], limits(), 1);
    put(&engine, &t, s1, 1, 0, 10, 1);
    let done = committed(engine.deny(&ctx(), &admin(&t, 2), &project));
    assert_eq!(done.fences.len(), 2);
    engine.close().expect("close");

    let rig = Rig::new(69);
    let engine = rig.open(&[30, 31], limits(), 1);
    put(&engine, &t, s1, 1, 0, 10, 1);
    put(&engine, &t, s2, 2, 0, 20, 2);
    // the WAL of group 31 fails its next sync: its fence cannot commit, and whether it did is not known
    rig.disk
        .with(|d| d.fail_next_sync_data(Path::new("data/g31/wal/seg-00000000000000000000")))
        .expect("arming the failure");
    match engine.deny(&ctx(), &admin(&t, 2), &project) {
        Outcome::Ambiguous(fault) => assert!(fault.latched(), "{fault:?}"),
        Outcome::Applied(done) => {
            panic!("a deny whose fence did not commit was reported done: {done:?}")
        }
        other => panic!("the deny was answered {other:?}"),
    }
    // asked again, it is still not done: the latched group refuses
    assert!(!matches!(
        engine.deny(&ctx(), &admin(&t, 2), &project),
        Outcome::Applied(_)
    ));
    engine.close().ok();
}

// ---------------------------------------------------------------------------------------------------------------
// the fence in the owner's order, on the simulator

const SLOT: u16 = 9;
const DIR: &str = "w/g09";

struct SimEnv {
    disk: SharedDisk<sp_sim::SimDisk>,
    t: Tenant,
    s: RouteSlot,
    deny: Arc<DenyEpoch>,
}

impl SimEnv {
    fn new(seed: u64) -> SimEnv {
        let (disk, _) = sim_disk(seed);
        SimEnv {
            disk,
            t: Tenant::new(),
            s: slot(SLOT),
            deny: Arc::new(DenyEpoch::new()),
        }
    }

    fn open(&self, world: &World<SimEvent>, state: &Arc<ProbeState>) -> Result<SimGroup, Fault> {
        SimGroup::open(
            probe(&self.disk, state),
            DIR,
            &SimGroupConfig {
                slot: self.s,
                incarnation: world.incarnation(),
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                acknowledge: false,
            },
            self.deny.clone(),
            Arc::new(world.clock().clone()),
        )
    }

    fn write(
        &self,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
        no: u64,
        time_ns: i64,
        epoch: u64,
    ) {
        let mut b = batch(
            &self.t,
            self.s,
            no,
            no,
            vec![metric(
                &self.t,
                self.s,
                0,
                time_ns,
                Value::Count(no),
                RETAIN,
            )],
        );
        b.policy_epoch = epoch;
        let meta = OpMeta {
            scope: self.t.scope_at(epoch),
            org: self.t.org,
            project: self.t.project,
            source: self.t.source,
        };
        group.propose(world, no, meta, sp_storage::entry::encode_batch(&b));
    }

    fn fence(
        &self,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
        token: u64,
        p: DeletePredicate,
    ) {
        let payload = fence_payload(&admin(&self.t, 2), id(77), &[p]).expect("a fence payload");
        group.propose_fence(world, token, payload);
    }
}

fn range_over(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Range {
        project: t.project,
        signal: Signal::Metric,
        start_ns: 100,
        end_ns: 200,
    }
}

fn restart_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = SimEnv::new(world.seed().0);
    let mut group = env
        .open(world, &ProbeState::new())
        .map_err(|e| e.to_string())?;
    // the log: a write inside the range (before the fence), the fence, a write inside the range (after it), a write
    // outside it
    env.write(world, &mut group, 1, 150, 1);
    env.fence(world, &mut group, 2, range_over(&env.t));
    env.write(world, &mut group, 3, 160, 2);
    env.write(world, &mut group, 4, 300, 2);
    while group.persisted() < 4 {
        if !group.pump(world) {
            return Err("the entries were never certified".to_owned());
        }
    }
    if group.published() != 0 {
        return Err("the metadata worker was faster than the WAL: nothing to replay".to_owned());
    }
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    if !env.deny.snapshot().is_empty() {
        return Err("the epoch was published before anything was applied".to_owned());
    }
    // the open replays the committed fence before the group serves: the epoch is published when it returns
    let mut group = env
        .open(world, &ProbeState::new())
        .map_err(|e| format!("reopen: {e}"))?;
    if group.report().replayed_committed != 4 {
        return Err(format!(
            "the entries were not replayed: {:?}",
            group.report()
        ));
    }
    let set = env.deny.snapshot();
    if !set.hides(env.t.org, env.t.project, Signal::Metric, 150)
        || set.hides(env.t.org, env.t.project, Signal::Metric, 300)
        || set.hides(env.t.org, env.t.project, Signal::Metric, 200)
        || set.org_epoch(env.t.org) != Some(2)
    {
        return Err(format!("the replayed fence is not in the epoch: {set:?}"));
    }
    // the writes ordered before the fence were admitted under the old policy, the one ordered after it inside the range
    // was rejected, the one outside it was admitted
    let kinds: Vec<Option<OutcomeKind>> = (1..=4)
        .map(|i| group.outcome(i).map(|o| o.map(|o| o.kind)))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let want = [
        Some(OutcomeKind::Admitted),
        Some(OutcomeKind::Fenced),
        Some(OutcomeKind::Denied),
        Some(OutcomeKind::Admitted),
    ];
    if kinds != want {
        return Err(format!("the outcomes are {kinds:?}, not {want:?}"));
    }
    Ok(())
}

// obligation: D12-13 kind=sim suite=group-fence-sim
#[test]
fn a_fence_in_the_log_resumes_before_intake_after_a_restart_and_rejects_later_matching_writes() {
    let suite = Suite::new("group-fence-sim", restart_suite);
    sim::evidence(&suite, 0..8);
}

/// A fence whose WAL sync fails: the group latches, the fence is answered ambiguous with the latch and its epoch is not
/// published (the completion of a deny is refused when a required local fence does not commit).
fn latch_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = SimEnv::new(world.seed().0);
    let mut group = env
        .open(world, &ProbeState::new())
        .map_err(|e| e.to_string())?;
    env.write(world, &mut group, 1, 150, 1);
    group.run(world);
    if group.take_replies().len() != 1 {
        return Err("the first write was not answered".to_owned());
    }
    env.disk
        .with(|d| d.fail_next_sync_data(Path::new("w/g09/wal/seg-00000000000000000000")))
        .map_err(|e| format!("arming the failure: {e}"))?;
    env.fence(world, &mut group, 2, range_over(&env.t));
    group.run(world);
    let replies = group.take_replies();
    match replies.as_slice() {
        [(2, Outcome::Ambiguous(fault))] if fault.latched() => {}
        other => return Err(format!("the failed fence was answered {other:?}")),
    }
    if !group.is_latched() || !env.deny.snapshot().is_empty() {
        return Err("a fence that did not commit was published or the group serves".to_owned());
    }
    Ok(())
}

// obligation: D12-13 kind=sim suite=group-fence-latch-sim
#[test]
fn a_fence_that_cannot_commit_latches_the_group_is_never_acknowledged_and_publishes_nothing() {
    let suite = Suite::new("group-fence-latch-sim", latch_suite);
    sim::evidence(&suite, 0..8);
}

/// Writes, a project-wide fence and more writes, in random bursts: the fence is published by the owner in the step that
/// applies it, so the writes released before it are released under the old epoch and the ones after it are not.
fn order_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = SimEnv::new(world.seed().0);
    let mut group = env
        .open(world, &ProbeState::new())
        .map_err(|e| e.to_string())?;
    let mut rng = world.seed().fork("fence").rng();
    for step in 0..6u64 {
        match step {
            0..=2 => env.write(world, &mut group, step + 1, 10 + step as i64, 1),
            3 => env.fence(
                world,
                &mut group,
                100,
                DeletePredicate::Project {
                    project: env.t.project,
                },
            ),
            _ => env.write(world, &mut group, step + 1, 10 + step as i64, 2),
        }
        for _ in 0..rng.below(8) {
            group.pump(world);
        }
    }
    group.run(world);
    let replies = group.take_replies();
    if replies.len() != 6 {
        return Err(format!("not every operation was answered: {replies:?}"));
    }
    let fence = replies
        .iter()
        .find(|(token, _)| *token == 100)
        .ok_or("the fence was not answered")?;
    match &fence.1 {
        Outcome::Applied(receipt) if receipt.cursor.index == 4 => {}
        other => return Err(format!("the fence was answered {other:?}")),
    }
    if !env.deny.snapshot().denies_project(env.t.org, env.t.project) {
        return Err("the fence was acknowledged and its epoch is not published".to_owned());
    }
    // the writes ordered before the fence, in the order they were released: some under the old epoch (applied), then, from
    // the cohort that holds the fence on, none: one cut, never a denied reply followed by an applied one
    let before: Vec<bool> = replies
        .iter()
        .filter(|(token, _)| (1..=3).contains(token))
        .map(|(_, outcome)| matches!(outcome, Outcome::Applied(_)))
        .collect();
    if before.windows(2).any(|w| !w[0] && w[1]) {
        return Err(format!(
            "a write was released under the old epoch after another was refused under the new one: {before:?}"
        ));
    }
    for (token, outcome) in &replies {
        let after_the_fence = *token >= 5 && *token <= 6;
        let refused = matches!(outcome, Outcome::Ambiguous(f) if f.code() == Code::Forbidden);
        if after_the_fence && !refused {
            return Err(format!(
                "write {token} after the fence was answered {outcome:?}"
            ));
        }
        if (1..=3).contains(token) && !(matches!(outcome, Outcome::Applied(_)) || refused) {
            return Err(format!(
                "write {token} before the fence was answered {outcome:?}"
            ));
        }
    }
    Ok(())
}

// obligation: I-meta-17
#[test]
fn deny_publication_is_an_owner_event_ordered_with_the_release_step() {
    let suite = Suite::new("group-fence-order", order_suite);
    sim::campaign(&suite, 0..16).unwrap_or_else(|report| panic!("{report}"));
}
