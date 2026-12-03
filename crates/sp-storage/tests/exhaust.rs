//! Row `O110-18` (ruling R-34), completed: running out of descriptors or memory is never damage and never a latch. A
//! refused open or listing that is not proven media damage is the retryable `unavailable` (the overloaded refusal)
//! wherever the store meets it (the open of a domain, a cut, an erasure), never `corrupt`, and it leaves the write
//! domain serving (ruling R-14 latches on the uncertainty of a sync or a write, not on a refused open).
//!
//! Each test sweeps the refusal over **every** open (and then every listing) the operation makes, in turn: the `n`-th
//! open since the operation began fails once with `DiskError::Exhausted`, for `n = 0, 1, 2, ...`, whichever file it
//! names, until an operation meets no refusal. A site that answers `corrupt` or latches, now or after a later change,
//! fails the sweep at the open it handles; nothing names the sites.

mod erase_support;
mod group_support;
mod read_support;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_durablefs::{CrashPoints, DurableDisk};
use sp_model::{Code, Ctx, Fault, NormalizedBatch, Outcome};
use sp_sim::Clock;
use sp_storage::deny::DeletePredicate;
use sp_storage::engine::{DomainName, Engine, Readiness, UnreadyReason};
use sp_storage::erase::EraseReport;
use sp_storage::erase_guard::NoGuard;
use sp_storage::sim_suite::ProbeState;
use sp_storage::store::SharedCrash;

const S: u16 = 30;

/// The most refusals a sweep walks through before it says the operation never ends.
const SWEEP_LIMIT: u64 = 400;

/// A batch of one marked log record: batch `no`, with `marker` in its body and its owner key, at `time_ns`.
fn log_batch(t: &Tenant, no: u64, marker: &[u8], time_ns: i64) -> NormalizedBatch {
    batch(
        t,
        slot(S),
        no,
        no,
        vec![marked(t, slot(S), marker, no as usize, time_ns)],
    )
}

fn put_log<X>(engine: &Engine<X>, t: &Tenant, no: u64, marker: &[u8], time_ns: i64)
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    applied(engine.append(&ctx(), &t.scope(), &log_batch(t, no, marker, time_ns)));
}

/// The tenants of the data below: `t` stays, `dead` is the other project of its organization.
fn tenants() -> (Tenant, Tenant) {
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    (t, dead)
}

/// A domain that holds a sealed segment (a cut) and entries above it, the dead project's rows included, closed again
/// as a restart finds it.
fn populated(seed: u64) -> (Rig, Tenant, Tenant) {
    let rig = Rig::new(seed);
    let (t, dead) = tenants();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &dead, 2, DEAD, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    put_log(&engine, &dead, 3, DEAD, 30);
    put_log(&engine, &t, 4, KEEP, 40);
    engine.close().expect("closed");
    (rig, t, dead)
}

fn rows(engine: &E, t: &Tenant) -> usize {
    read_bodies(engine, t, i64::MIN, i64::MAX)
        .expect("the retained rows")
        .len()
}

/// What the answer to resource exhaustion is: `unavailable` and transient, which is neither the `corrupt` of damage nor
/// the permanent `unavailable` of a latch.
fn assert_retryable(fault: &Fault, what: &str) {
    assert_ne!(fault.code(), Code::Corrupt, "{what}: {fault:?}");
    assert!(
        fault.code() == Code::Unavailable && fault.retryable(),
        "{what}: not a retryable refusal: {fault:?}"
    );
}

fn must_open(rig: &Rig, incarnation: u64, what: &str) -> Arc<E> {
    match Engine::open(rig.config(&[S], limits(), incarnation)) {
        Ok(engine) => engine,
        Err(fault) => panic!("{what}: the domain does not open again: {fault:?}"),
    }
}

/// A refusal was injected and the engine must serve as before: not latched, and a write is acknowledged.
fn assert_serving(engine: &E, t: &Tenant, what: &str) {
    assert_eq!(engine.readiness(), Readiness::Ready, "{what}");
    match engine.append(&ctx(), &t.scope(), &log_batch(t, 100, KEEP, 1100)) {
        Outcome::Applied(_) => {}
        other => panic!("{what}: a write after the refusal was answered {other:?}"),
    }
}

/// How a sweep arms the `n`-th refusal.
type Arm = fn(&ProbeState, u64);

fn refuse_open(state: &ProbeState, skip: u64) {
    state.exhaust_next_open("", skip);
}

fn refuse_listing(state: &ProbeState, skip: u64) {
    state.exhaust_next_list("", skip);
}

/// What a sweep over one operation saw: the refusals it answered with a fault, and the ones it absorbed (a probe that
/// takes the refusal as "no record, check everything").
#[derive(Default)]
struct Seen {
    faulted: u64,
    absorbed: u64,
}

fn sweep_open(label: &str, arm: Arm) -> Seen {
    let mut seen = Seen::default();
    for n in 0..SWEEP_LIMIT {
        let (rig, t, _dead) = populated(910);
        arm(&rig.state, n);
        let opened = Engine::open(rig.config(&[S], limits(), 2));
        let met = rig.state.exhaustions();
        let at = rig.state.last_exhausted();
        rig.state.disarm_exhaustion();
        match opened {
            Ok(engine) => {
                // the refusal was absorbed, or the open never got as far as the `n`-th call
                engine.close().expect("closed");
                if met == 0 {
                    return seen;
                }
                seen.absorbed += 1;
            }
            Err(fault) => {
                let what = format!("{label} #{n}, refused {at}");
                assert_eq!(met, 1, "{what}: the fault is not the injected one");
                assert_retryable(&fault, &what);
                seen.faulted += 1;
                // the refusal left nothing behind: the domain opens again, serves its data and is not latched
                let engine = must_open(&rig, 3, &what);
                assert_eq!(rows(&engine, &t), 1, "{what}");
                assert_serving(&engine, &t, &what);
                engine.close().expect("closed");
            }
        }
    }
    panic!("{label}: still met a refusal after {SWEEP_LIMIT} calls");
}

// obligation: O110-18 kind=production
#[test]
fn an_open_refused_at_any_open_is_retryable_never_corrupt_and_latches_nothing() {
    let seen = sweep_open("open", refuse_open);
    assert!(
        seen.faulted >= 8,
        "the sweep refused only {} opens with a fault ({} absorbed): the open reads far more files than that",
        seen.faulted,
        seen.absorbed
    );
}

// obligation: O110-18 kind=production
#[test]
fn an_open_refused_at_any_listing_is_retryable_never_corrupt_and_latches_nothing() {
    let seen = sweep_open("open listing", refuse_listing);
    assert!(
        seen.faulted + seen.absorbed >= 2,
        "the sweep refused only {} listings",
        seen.faulted + seen.absorbed
    );
}

// obligation: O110-18 kind=production
#[test]
fn the_creation_of_a_domain_refused_at_any_open_is_retryable_and_can_be_repeated() {
    let mut faulted = 0;
    for n in 0..SWEEP_LIMIT {
        let rig = Rig::new(911);
        rig.state.exhaust_next_open("", n);
        let opened = Engine::open(rig.config(&[S], limits(), 1));
        let met = rig.state.exhaustions();
        let at = rig.state.last_exhausted();
        rig.state.disarm_exhaustion();
        match opened {
            Ok(engine) => {
                engine.close().expect("closed");
                if met == 0 {
                    break;
                }
            }
            Err(fault) => {
                let what = format!("creation #{n}, refused {at}");
                assert_retryable(&fault, &what);
                faulted += 1;
                // nothing was ever acknowledged from it: no half-made domain refuses the next open
                let engine = must_open(&rig, 2, &what);
                assert_eq!(engine.readiness(), Readiness::Ready, "{what}");
                engine.close().expect("closed");
            }
        }
    }
    assert!(faulted >= 4, "the sweep refused only {faulted} opens");
}

/// An operation of an open engine that a sweep refuses at its `n`-th call, and what must hold once it is done.
struct Operation {
    label: &'static str,
    /// What the operation needs on top of the populated domain, made before the refusal is armed.
    setup: fn(&E, &Tenant),
    run: fn(&E, &Tenant) -> Result<(), Fault>,
    done: fn(&Rig, &E, &Tenant, &str),
}

/// Sweeps `op`: after a refused attempt the engine is not latched and serves, and the same operation succeeds when it is
/// repeated; an attempt that went through (the refusal was absorbed) satisfies what the operation promises as well.
fn sweep_engine(op: &Operation, arm: Arm) {
    let mut faulted = 0u64;
    for n in 0..SWEEP_LIMIT {
        let (rig, t, dead) = populated(912);
        let engine = must_open(&rig, 2, op.label);
        // the deny fence is part of the setup, not of the swept operation
        let denied = engine.deny(
            &ctx(),
            &admin(&t, 1),
            &[DeletePredicate::Project {
                project: dead.project,
            }],
        );
        assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
        (op.setup)(&engine, &t);
        arm(&rig.state, n);
        let attempt = (op.run)(&engine, &t);
        let met = rig.state.exhaustions();
        let at = rig.state.last_exhausted();
        rig.state.disarm_exhaustion();
        let what = format!("{} #{n}, refused {at}", op.label);
        match attempt {
            Ok(()) => {
                // absorbed, or the operation never got as far as the `n`-th call
                (op.done)(&rig, &engine, &t, &what);
                assert_serving(&engine, &t, &what);
                engine.close().expect("closed");
                if met == 0 {
                    break;
                }
            }
            Err(fault) => {
                assert_eq!(met, 1, "{what}: the fault is not the injected one");
                assert_retryable(&fault, &what);
                faulted += 1;
                // the refusal left the engine serving, and the operation can be repeated
                assert_serving(&engine, &t, &what);
                (op.run)(&engine, &t).unwrap_or_else(|fault| {
                    panic!("{what}: the repeated operation failed: {fault:?}")
                });
                (op.done)(&rig, &engine, &t, &what);
                engine.close().expect("closed");
            }
        }
    }
    assert!(
        faulted >= 3,
        "{}: the sweep refused only {faulted} calls with a fault",
        op.label
    );
}

const ERASURE: Operation = Operation {
    label: "erasure",
    setup: |_, _| {},
    run: |engine, t| engine.erase(&ctx(), &admin(t, 1), &NoGuard).map(|_| ()),
    done: |rig, engine, t, what| {
        let found = scan(&sim_files(&rig.disk, "data"), DEAD);
        assert!(found.nowhere(), "{what}: erased bytes survive: {found:?}");
        assert!(rows(engine, t) >= 1, "{what}: the retained rows are gone");
    },
};

const CUT: Operation = Operation {
    label: "cut",
    // something above the last cut to seal
    setup: |engine, t| put_log(engine, t, 50, KEEP, 50),
    run: |engine, _| engine.cut_now(&ctx(), slot(S)).map(|_| ()),
    done: |_, engine, t, what| {
        assert!(rows(engine, t) >= 2, "{what}: the rows of the cut");
    },
};

// obligation: O110-18 kind=production
#[test]
fn an_erasure_refused_at_any_open_is_retryable_never_corrupt_and_latches_nothing() {
    sweep_engine(&ERASURE, refuse_open);
}

// obligation: O110-18 kind=production
#[test]
fn an_erasure_refused_at_any_listing_is_retryable_never_corrupt_and_latches_nothing() {
    sweep_engine(&ERASURE, refuse_listing);
}

// obligation: O110-18 kind=production
#[test]
fn a_cut_refused_at_any_open_is_retryable_never_corrupt_and_latches_nothing() {
    sweep_engine(&CUT, refuse_open);
}

/// The write path must not open a file in the middle of a batch: a refusal there fails an action, and a failed action
/// latches the group and the domain. The handles it needs (the frontier, the tail segment) are opened by the open, where
/// a refusal is a refused open.
// obligation: O110-18 kind=production
#[test]
fn the_first_writes_after_an_open_need_no_open_so_exhaustion_cannot_latch_them() {
    for fresh in [false, true] {
        let (rig, t) = if fresh {
            (Rig::new(913), tenants().0)
        } else {
            let (rig, t, _) = populated(913);
            (rig, t)
        };
        let engine = must_open(&rig, 2, "the first writes");
        // every open from now on is refused, once: the writes below must not meet it
        rig.state.exhaust_next_open("", 0);
        for no in 60..64 {
            let outcome = engine.append(
                &ctx(),
                &t.scope(),
                &log_batch(&t, no, KEEP, 1000 + no as i64),
            );
            assert!(
                matches!(outcome, Outcome::Applied(_)),
                "write {no} (creation: {fresh}) was answered {outcome:?}; refused: {:?}",
                rig.state.last_exhausted()
            );
        }
        assert_eq!(
            rig.state.exhaustions(),
            0,
            "a write opened {} (creation: {fresh})",
            rig.state.last_exhausted()
        );
        rig.state.disarm_exhaustion();
        assert_eq!(engine.readiness(), Readiness::Ready);
        engine.close().expect("closed");
    }
}

/// The descriptor table fills up right after the first erasure committed its generation: from its crash point
/// `root_committed` on, every open of the root pointer is refused until the test disarms it.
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

/// The limits of an engine whose WAL segments are small: a few writes roll to the next segment.
fn small_segments() -> sp_storage::engine::Limits {
    let mut small = limits();
    small.segment_bytes = 16 * 512;
    small
}

/// Opens an engine on `rig` that starves the read-back of an erasure's commit, and gives the dead project's rows away.
fn starved_engine(rig: &Rig, t: &Tenant, dead: &Tenant) -> Arc<E> {
    engine_with_crash(
        rig,
        t,
        dead,
        SharedCrash::new(StarveAfterCommit {
            state: rig.state.clone(),
            fired: AtomicBool::new(false),
        }),
    )
}

/// Opens an engine on `rig` with the crash points `crash` and gives the dead project's rows away.
fn engine_with_crash(rig: &Rig, t: &Tenant, dead: &Tenant, crash: SharedCrash) -> Arc<E> {
    let mut config = rig.config(&[S], limits(), 2);
    config.crash = crash;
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

/// Runs the erasure of `t`'s organization until the descriptor table has refused `refusals` calls, then ends its
/// context (a caller that gives up waiting).
fn erase_until_refused(
    engine: &E,
    t: &Tenant,
    state: &Arc<ProbeState>,
    refusals: u64,
) -> Result<EraseReport, Fault> {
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
    let erased = engine.erase(&context, &admin(t, 1), &NoGuard);
    finished.store(true, Ordering::SeqCst);
    watcher.join().expect("the watcher");
    erased
}

/// Ruling R-34 on the read-back of an erasure that committed: a descriptor table that stays full is not a mismatch. The
/// erasure answers a retryable fault when its context ends, the domain is not latched, the committed generation stays
/// published and the next call verifies and installs it again.
// obligation: O110-18 kind=production
#[test]
fn the_read_back_of_a_committed_erasure_that_is_refused_for_resources_is_retryable_and_converges() {
    let (rig, t, dead) = populated(930);
    let engine = starved_engine(&rig, &t, &dead);
    let refused =
        erase_until_refused(&engine, &t, &rig.state, 12).expect_err("the read-back is refused");
    assert!(
        rig.state.exhaustions() >= 12,
        "the read-back was not retried over time"
    );
    assert_retryable(&refused, "the erasure");
    assert_eq!(engine.readiness(), Readiness::Ready, "the domain latched");

    // the resource is back: the next call finishes what the commit started, and the erasure it asked for
    rig.state.disarm_exhaustion();
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("the repeated erasure");
    assert!(report.complete, "{report:?}");
    let found = scan(&sim_files(&rig.disk, "data"), DEAD);
    assert!(found.nowhere(), "erased bytes survive: {found:?}");
    assert!(rows(&engine, &t) >= 1, "the retained rows are gone");
    assert_serving(&engine, &t, "after the converged erasure");
    engine.close().expect("closed");
}

/// The same refusal, and the process restarts instead of calling again: the open serves the generation the root
/// published (the path of the crash point `root_committed`) and takes the superseded files away.
// obligation: O110-18 kind=production
#[test]
fn a_committed_erasure_whose_read_back_was_refused_is_finished_by_the_next_open() {
    let (rig, t, dead) = populated(931);
    let engine = starved_engine(&rig, &t, &dead);
    let refused =
        erase_until_refused(&engine, &t, &rig.state, 12).expect_err("the read-back is refused");
    assert_retryable(&refused, "the erasure");
    rig.state.disarm_exhaustion();
    engine.close().expect("closed");

    let engine = must_open(&rig, 3, "the open after the refused read-back");
    let found = scan(&sim_files(&rig.disk, "data"), DEAD);
    assert!(found.nowhere(), "erased bytes survive the open: {found:?}");
    assert!(rows(&engine, &t) >= 1, "the retained rows are gone");
    assert_serving(&engine, &t, "after the open");
    engine.close().expect("closed");
}

/// Ruling R-39 on the creation mark: a refused create of its temporary file made no entry and changed nothing, so it
/// is the retryable refusal on a healthy domain, never `latched`.
// obligation: O110-18 kind=production
#[test]
fn a_creation_mark_whose_temporary_file_is_refused_is_retryable_and_latches_nothing() {
    let rig = Rig::new(932);
    rig.state.exhaust_next_create("CREATED.tmp", 0);
    let opened = Engine::open(rig.config(&[S], limits(), 1));
    assert_eq!(
        rig.state.exhaustions(),
        1,
        "the creation never reached the mark"
    );
    rig.state.disarm_exhaustion();
    let fault = opened.err().expect("the creation is refused");
    assert_retryable(&fault, "the creation mark");
    let engine = must_open(&rig, 2, "the creation after the refused mark");
    assert_eq!(engine.readiness(), Readiness::Ready);
    engine.close().expect("closed");
}

/// Ruling R-39 on the WAL: a segment roll that is refused for want of a descriptor wrote no byte (the file was never
/// made), so the write that needed it is refused retryably, certainly not committed, and nothing latches. A failed
/// write or sync of a segment still latches (R-14; the tests of the WAL).
// obligation: O110-18 kind=production
#[test]
fn a_segment_roll_refused_for_resources_fails_the_write_retryably_and_latches_nothing() {
    let rig = Rig::new(933);
    let t = tenants().0;
    let engine = rig.open(&[S], small_segments(), 1);
    rig.state.exhaust_next_create("seg-00000000000000000001", 0);
    let mut done = 0u64;
    let mut refused = None;
    for no in 1..400u64 {
        match engine.append(
            &ctx(),
            &t.scope(),
            &log_batch(&t, no, KEEP, 100 + no as i64),
        ) {
            Outcome::Applied(_) => done += 1,
            other => {
                refused = Some((no, other));
                break;
            }
        }
    }
    let (no, outcome) = refused.expect("the writes never rolled the segment");
    assert_eq!(
        rig.state.exhaustions(),
        1,
        "the refusal was not the one injected"
    );
    assert!(
        matches!(&outcome, Outcome::NotCommitted(_))
            && outcome.fault().is_some_and(|fault| fault.retryable()),
        "the write behind the refused roll was answered {outcome:?}"
    );
    rig.state.disarm_exhaustion();
    assert_eq!(engine.readiness(), Readiness::Ready, "the domain latched");

    // the same write, and many after it, are acknowledged; and the log is whole after a restart
    for no in no..no + 60 {
        match engine.append(
            &ctx(),
            &t.scope(),
            &log_batch(&t, no, KEEP, 100 + no as i64),
        ) {
            Outcome::Applied(_) => done += 1,
            other => panic!("write {no} after the refusal was answered {other:?}"),
        }
    }
    engine.close().expect("closed");
    let engine = Engine::open(rig.config(&[S], small_segments(), 2))
        .unwrap_or_else(|fault| panic!("the open after the refused roll: {fault:?}"));
    assert_eq!(rows(&engine, &t) as u64, done);
    engine.close().expect("closed");
}

/// The clock of the engine moves by `by` (the test is its one writer).
fn tick(rig: &Rig, by: Duration) {
    rig.clock.advance_to(rig.clock.now_mono().plus(by));
}

/// What the engine's own retry may take on its clock once the resource is back: its pause between two attempts is at
/// most two seconds, and a little more is allowed for the step of this test.
const RESUME_BOUND: Duration = Duration::from_millis(2100);

/// Runs the erasure of `t`'s organization under a deadline of one second of the engine's clock until the descriptor
/// table has refused `refusals` calls, then the clock passes the deadline (a caller whose deadline ended).
fn erase_past_deadline(
    engine: &E,
    t: &Tenant,
    rig: &Rig,
    refusals: u64,
) -> Result<EraseReport, Fault> {
    let context = ctx().child(&*rig.clock, Duration::from_secs(1));
    let (state, clock) = (rig.state.clone(), rig.clock.clone());
    let finished = Arc::new(AtomicBool::new(false));
    let flag = finished.clone();
    let watcher = std::thread::spawn(move || {
        let started = Instant::now();
        while !flag.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(30) {
            if state.exhaustions() >= refusals {
                clock.advance_to(clock.now_mono().plus(Duration::from_secs(2)));
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let erased = engine.erase(&context, &admin(t, 1), &NoGuard);
    finished.store(true, Ordering::SeqCst);
    watcher.join().expect("the watcher");
    erased
}

/// Whether the answer is the retryable refusal of a write that was not committed.
fn is_retryable_refusal(outcome: &Outcome<sp_model::Receipt>) -> bool {
    matches!(outcome, Outcome::NotCommitted(_))
        && outcome.fault().is_some_and(|fault| fault.retryable())
}

/// Ruling R-39 on the group after an erasure committed and its caller's deadline ended before the read-back could be
/// made (the descriptor table was full): the group must not stay stopped until someone asks again. No further erase
/// call is made. While the table is full the writes get the retryable refusal and the owner keeps trying on the
/// engine's clock without latching; once it has room, the owner's own retry installs the generation and the writes
/// resume within a bounded time of that clock.
// obligation: O110-18 kind=production
#[test]
fn a_committed_erasure_left_unread_is_finished_by_the_owner_when_no_one_calls_again() {
    let (rig, t, dead) = populated(934);
    let engine = starved_engine(&rig, &t, &dead);
    let refused = erase_past_deadline(&engine, &t, &rig, 12).expect_err("the read-back is refused");
    assert_retryable(&refused, "the erasure");
    assert_eq!(engine.readiness(), Readiness::Ready, "the domain latched");

    // while the erasure is unread the group is stopped, and says so with the retryable refusal
    let stopped = engine.append(&ctx(), &t.scope(), &log_batch(&t, 100, KEEP, 1100));
    assert!(is_retryable_refusal(&stopped), "{stopped:?}");

    // the table stays full: the owner keeps trying on the engine's clock, and nothing latches
    let before = rig.state.exhaustions();
    let started = Instant::now();
    while rig.state.exhaustions() == before {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the owner never tried the read-back again"
        );
        tick(&rig, Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(engine.readiness(), Readiness::Ready, "the retry latched");
    let stopped = engine.append(&ctx(), &t.scope(), &log_batch(&t, 100, KEEP, 1100));
    assert!(is_retryable_refusal(&stopped), "{stopped:?}");

    // the resource is back and nobody calls erase again: the writes resume within a bounded time of the clock
    rig.state.disarm_exhaustion();
    let returned = rig.clock.now_mono();
    let started = Instant::now();
    loop {
        let outcome = engine.append(&ctx(), &t.scope(), &log_batch(&t, 100, KEEP, 1100));
        match &outcome {
            Outcome::Applied(_) => break,
            other => assert!(is_retryable_refusal(other), "{other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the writes did not resume"
        );
        // the engine's clock runs for the bound and no further: what is left is the retry's own run
        let left = RESUME_BOUND.saturating_sub(rig.clock.now_mono().since(returned));
        if !left.is_zero() {
            tick(&rig, left.min(Duration::from_millis(100)));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        rig.clock.now_mono().since(returned) <= RESUME_BOUND,
        "the writes resumed only after {:?} of the engine's clock",
        rig.clock.now_mono().since(returned)
    );
    assert_eq!(engine.readiness(), Readiness::Ready);

    // the erasure the owner finished is reported by the next call, which also takes the superseded files away
    let report = engine.reclaim(&ctx(), &NoGuard).expect("the reclamation");
    assert_eq!(report.slots.len(), 1, "{report:?}");
    assert!(report.complete, "{report:?}");
    let found = scan(&sim_files(&rig.disk, "data"), DEAD);
    assert!(found.nowhere(), "erased bytes survive: {found:?}");
    assert!(rows(&engine, &t) >= 1, "the retained rows are gone");
    engine.close().expect("closed");
}

/// Starves the read-back of the first erasure's commit (as [`StarveAfterCommit`]) and cancels the context `victim` when
/// the second erasure has staged its snapshot: that one is given up before it commits.
struct StarveThenCancel {
    state: Arc<ProbeState>,
    fired: AtomicBool,
    snapshots: AtomicU64,
    victim: Mutex<Option<Ctx>>,
}

impl CrashPoints for StarveThenCancel {
    fn hit(&self, point: &'static str) {
        if point == "root_committed" && !self.fired.swap(true, Ordering::SeqCst) {
            self.state.exhaust_opens_from("CURRENT", 0);
        }
        if point == "snapshot_sealed"
            && self.snapshots.fetch_add(1, Ordering::SeqCst) == 1
            && let Some(victim) = self
                .victim
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        {
            victim.cancel();
        }
    }
}

/// An erasure a call finished for the one it asked (the committed one whose read-back was refused) is not lost when the
/// asked erasure then fails: its report is kept and the next call reports it.
// obligation: O110-18 kind=production
#[test]
fn the_report_of_a_resumed_erasure_is_kept_when_the_asked_erasure_then_fails() {
    let (rig, t, dead) = populated(935);
    let victim = ctx();
    let engine = engine_with_crash(
        &rig,
        &t,
        &dead,
        SharedCrash::new(StarveThenCancel {
            state: rig.state.clone(),
            fired: AtomicBool::new(false),
            snapshots: AtomicU64::new(0),
            victim: Mutex::new(Some(victim.clone())),
        }),
    );
    let refused =
        erase_until_refused(&engine, &t, &rig.state, 12).expect_err("the read-back is refused");
    assert_retryable(&refused, "the first erasure");
    rig.state.disarm_exhaustion();

    // this call finishes the first erasure, and its own erasure is given up (its context ends)
    engine
        .erase(&victim, &admin(&t, 1), &NoGuard)
        .expect_err("the asked erasure is given up");
    assert_eq!(engine.readiness(), Readiness::Ready, "the domain latched");

    // the erasure it finished is reported by the next call, and not lost with the error
    let report = engine.reclaim(&ctx(), &NoGuard).expect("the reclamation");
    assert_eq!(
        report.slots.len(),
        1,
        "the finished erasure was lost: {report:?}"
    );
    assert!(report.complete, "{report:?}");
    let found = scan(&sim_files(&rig.disk, "data"), DEAD);
    assert!(found.nowhere(), "erased bytes survive: {found:?}");
    assert_serving(&engine, &t, "after the failed erasure");
    engine.close().expect("closed");
}

/// Ruling R-39 (6): `ENOSPC` on a create is not a refusal for resources. Every create an operation makes is failed in
/// turn with a full disk, whichever file it names: whatever the operation answers, the node is unready (a latch of the
/// write domain, design section 7.1, ruling R-27) and the fault is not the retryable one.
fn sweep_full_disk(op: &Operation) {
    for n in 0..SWEEP_LIMIT {
        let (rig, t, dead) = populated(940);
        let engine = must_open(&rig, 2, op.label);
        let denied = engine.deny(
            &ctx(),
            &admin(&t, 1),
            &[DeletePredicate::Project {
                project: dead.project,
            }],
        );
        assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
        (op.setup)(&engine, &t);
        rig.state.full_next_create("", n);
        let attempt = (op.run)(&engine, &t);
        let met = rig.state.full_creates();
        let at = rig.state.last_exhausted();
        rig.state.disarm_exhaustion();
        let what = format!("{} #{n}, full disk at {at}", op.label);
        if met == 0 {
            // the operation never got as far as the `n`-th create
            attempt.unwrap_or_else(|fault| panic!("{what}: {fault:?}"));
            engine.close().expect("closed");
            // every earlier `n` failed a create
            assert!(n >= 3, "{}: the sweep failed only {n} creates", op.label);
            return;
        }
        assert_eq!(met, 1, "{what}");
        if let Err(fault) = &attempt {
            assert!(
                !fault.retryable(),
                "{what}: a full disk is retryable: {fault:?}"
            );
        }
        assert_eq!(
            engine.readiness(),
            Readiness::Unready {
                domains: vec![DomainName::slot(slot(S))],
                reason: UnreadyReason::Latched,
            },
            "{what}: a create that failed for a full disk did not make the node unready"
        );
        // a latched engine is closed as a restart would; whether it says so is not the point here
        let _ = engine.close();
    }
    panic!("{}: still met a create after {SWEEP_LIMIT} calls", op.label);
}

// obligation: O110-18 kind=production
#[test]
fn a_full_disk_at_any_create_of_an_erasure_latches_the_domain_and_makes_the_node_unready() {
    sweep_full_disk(&ERASURE);
}

// obligation: O110-18 kind=production
#[test]
fn a_full_disk_at_any_create_of_a_cut_latches_the_domain_and_makes_the_node_unready() {
    sweep_full_disk(&CUT);
}

// obligation: O110-18 kind=production
#[test]
fn a_full_disk_at_any_create_of_a_new_domain_fails_the_open_and_is_not_retryable() {
    for n in 0..SWEEP_LIMIT {
        let rig = Rig::new(941);
        rig.state.full_next_create("", n);
        let opened = Engine::open(rig.config(&[S], limits(), 1));
        let met = rig.state.full_creates();
        let at = rig.state.last_exhausted();
        rig.state.disarm_exhaustion();
        let what = format!("creation #{n}, full disk at {at}");
        match opened {
            Ok(engine) => {
                engine.close().expect("closed");
                assert_eq!(met, 0, "{what}: the full disk was absorbed");
                assert!(n >= 4, "only {n} creates of a new domain were failed");
                return;
            }
            Err(fault) => {
                assert_eq!(met, 1, "{what}: the fault is not the injected one");
                assert!(
                    !fault.retryable(),
                    "{what}: a full disk is retryable: {fault:?}"
                );
            }
        }
    }
    panic!("the creation of a domain still met a create after {SWEEP_LIMIT} calls");
}

/// The roll of a WAL segment: the create of the next segment fails with a full disk, which latches the group and the
/// domain (the WAL did before this test; the sweeps above cover every other create).
// obligation: O110-18 kind=production
#[test]
fn a_full_disk_at_the_roll_of_a_wal_segment_makes_the_node_unready() {
    let rig = Rig::new(942);
    let t = tenants().0;
    let engine = rig.open(&[S], small_segments(), 1);
    rig.state.full_next_create("seg-00000000000000000001", 0);
    let mut refused = None;
    for no in 1..400u64 {
        match engine.append(
            &ctx(),
            &t.scope(),
            &log_batch(&t, no, KEEP, 100 + no as i64),
        ) {
            Outcome::Applied(_) => {}
            other => {
                refused = Some(other);
                break;
            }
        }
    }
    let outcome = refused.expect("the writes never rolled the segment");
    assert_eq!(rig.state.full_creates(), 1, "the full disk was not met");
    rig.state.disarm_exhaustion();
    assert!(
        outcome.fault().is_some_and(|fault| !fault.retryable()),
        "the write behind the failed roll was answered {outcome:?}"
    );
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(slot(S))],
            reason: UnreadyReason::Latched,
        }
    );
    let _ = engine.close();
}
