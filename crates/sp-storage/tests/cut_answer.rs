//! A cut is answered after the view that holds its sealed segments is published (Task 1.9: the flake of `gap_stall`).
//!
//! `cut_now` returns the report of a cut. A reader that starts at that answer pins the published view; if the loop that
//! finished the cut answered first and published afterwards, the reader pins the view the cut replaced (its rows are
//! read through the WAL, not from the sealed file the report names), and a test or a caller that arranged the files a
//! read opens by cutting first is wrong by a few microseconds, at random. The order is the one of an append (the reply
//! is released after the view that shows the row is published) and of an erasure (the new view, then the answer).
//!
//! The test parks the event loop at the crash point `cut_view_published`, which the loop hits right after the view of
//! the cut is published and before the cut is answered, and shows that the cut has not been answered while the loop
//! stands there.

mod group_support;
mod read_support;

use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use group_support::*;
use read_support::*;
use sp_durablefs::CrashPoints;
use sp_storage::engine::Engine;
use sp_storage::store::SharedCrash;

#[derive(Default)]
struct ParkState {
    parked: bool,
    released: bool,
}

/// Where a parked thread waits, and the test that parks and releases it.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<ParkState>, Condvar)>);

impl Gate {
    fn state(&self) -> std::sync::MutexGuard<'_, ParkState> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait_parked(&self, timeout: Duration) -> bool {
        let started = Instant::now();
        let mut state = self.state();
        while !state.parked {
            let Some(left) = timeout.checked_sub(started.elapsed()) else {
                return false;
            };
            state = self
                .0
                .1
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    fn release(&self) {
        self.state().released = true;
        self.0.1.notify_all();
    }
}

/// Lets go of a parked thread however the test ends, so that a failed assertion does not leave the engine's loop
/// stuck behind it.
struct ReleaseOnDrop(Gate);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// A crash-point hook that parks the thread that hits `point`, once released it goes on.
struct Park {
    point: &'static str,
    gate: Gate,
}

impl CrashPoints for Park {
    fn hit(&self, point: &'static str) {
        if point != self.point {
            return;
        }
        let mut state = self.gate.state();
        state.parked = true;
        self.gate.0.1.notify_all();
        while !state.released {
            state = self
                .gate
                .0
                .1
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[test]
fn a_cut_is_answered_only_after_the_view_that_holds_its_segments_is_published() {
    let rig = Rig::new(1901);
    let (t, a) = (Tenant::new(), slot(30));
    let gate = Gate::default();
    let mut config = rig.config(&[30], limits(), 1);
    config.crash = SharedCrash::new(Park {
        point: "cut_view_published",
        gate: gate.clone(),
    });
    let engine = Engine::open(config).unwrap_or_else(|e| panic!("open: {e}"));
    // declared after the engine: dropped before it
    let _release = ReleaseOnDrop(gate.clone());
    for n in 1..=3 {
        put(&engine, &t, a, n, 0, 10 * n as i64, n);
    }

    // a cut, asked for on a thread of its own: the loop parks right after it published the view of the cut
    let (tx, rx) = mpsc::channel();
    let asker = {
        let engine = engine.clone();
        thread::spawn(move || {
            tx.send(engine.cut_now(&ctx(), a).map(|report| report.is_some()))
                .ok();
        })
    };
    assert!(gate.wait_parked(WAIT), "the cut never published its view");
    match rx.recv_timeout(Duration::from_millis(300)) {
        Err(mpsc::RecvTimeoutError::Timeout) => {}
        other => panic!(
            "the cut was answered ({other:?}) while its loop had not gone on from the publication of its view: \
             a reader that starts at that answer can pin the view the cut replaced"
        ),
    }
    gate.release();
    let answered = rx.recv_timeout(WAIT).expect("the answer of the cut");
    assert!(
        matches!(answered, Ok(true)),
        "the cut answered {answered:?}"
    );
    asker.join().expect("the thread of the cut");

    // a reader that starts at the answer reads the three rows from the sealed file of the cut
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("a scan after the cut");
    let rows = drain(&mut scan).expect("the rows after the cut");
    assert_eq!(rows.len(), 3);
    assert!(
        engine.open_file_handles(a).is_some_and(|open| open >= 1),
        "the rows of the cut were not read from its sealed file: {:?} handles open",
        engine.open_file_handles(a)
    );
    drop(scan);
    engine.close().expect("close");
}
