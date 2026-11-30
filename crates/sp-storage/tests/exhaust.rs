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

use std::sync::Arc;

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_durablefs::DurableDisk;
use sp_model::{Code, Fault, NormalizedBatch, Outcome};
use sp_storage::deny::DeletePredicate;
use sp_storage::engine::{Engine, Readiness};
use sp_storage::erase_guard::NoGuard;
use sp_storage::sim_suite::ProbeState;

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
