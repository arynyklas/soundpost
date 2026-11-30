//! What an erasure leaves behind (row `O110-4`): a file this build does not write in the directory of a superseded
//! generation is erasure residue, not live state, and is never removed; and the bytes of a superseded generation that a
//! crash left behind between the root's commit and the reclamation are removed by the next open, under the guard of the
//! configuration, not by whoever remembers to run a reclamation.

mod erase_support;
mod group_support;
mod read_support;

use std::path::Path;
use std::sync::Arc;

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_durablefs::CrashPoints;
use sp_model::{NormalizedBatch, Outcome};
use sp_sim::{CrashPolicy, Disk};
use sp_storage::deny::DeletePredicate;
use sp_storage::engine::Engine;
use sp_storage::erase_guard::{EraseGuard, NoGuard};
use sp_storage::residual::{FileClass, HeldReason, ResidualFile};
use sp_storage::sim_suite::ProbeState;
use sp_storage::store::SharedCrash;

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

fn put_log(engine: &E, t: &Tenant, no: u64, marker: &[u8], time_ns: i64) {
    applied(engine.append(&ctx(), &t.scope(), &log_batch(t, no, marker, time_ns)));
}

fn tenants() -> (Tenant, Tenant) {
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    (t, dead)
}

/// Writes the rows of the dead project (one of them sealed by a cut) and of the staying one, denies the dead project.
fn write_and_deny(engine: &E, t: &Tenant, dead: &Tenant) {
    put_log(engine, dead, 1, DEAD, 10);
    put_log(engine, dead, 2, DEAD, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    put_log(engine, dead, 3, DEAD, 30);
    put_log(engine, t, 4, KEEP, 40);
    let denied = engine.deny(
        &ctx(),
        &admin(t, 1),
        &[DeletePredicate::Project {
            project: dead.project,
        }],
    );
    assert!(matches!(denied, Outcome::Applied(_)), "{denied:?}");
}

fn plant(rig: &Rig, path: &str) {
    rig.disk.with(|d| {
        let file = d.create(Path::new(path)).expect("create");
        d.write_all_at(file, 0, b"not a file of this build")
            .expect("write");
        d.sync_data(file).expect("sync");
    });
}

fn present(rig: &Rig, path: &str) -> bool {
    rig.disk
        .with(|d| d.list(Path::new(path).parent().expect("a directory")))
        .expect("a listing")
        .iter()
        .any(|name| Some(name.as_str()) == Path::new(path).file_name().and_then(|n| n.to_str()))
}

fn file<'a>(files: &'a [ResidualFile], path: &str) -> &'a ResidualFile {
    files
        .iter()
        .find(|f| f.path == path)
        .unwrap_or_else(|| panic!("{path} is not in the report: {files:#?}"))
}

// obligation: O110-4 kind=production
#[test]
fn an_unknown_file_of_a_superseded_generation_is_residue_never_live_and_never_removed() {
    let rig = Rig::new(920);
    let (t, dead) = tenants();
    let engine = rig.open(&[S], limits(), 1);
    write_and_deny(&engine, &t, &dead);
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    assert!(engine.residual().is_clean());

    // strays: in the superseded generation's WAL and metadata directories, and (for contrast) in the live one's
    for path in ["wal/stray.tmp", "meta/stray.tmp", "wal-2/stray.tmp"] {
        plant(&rig, &format!("{DIR}/{path}"));
    }
    let residual = engine.residual();
    for path in ["wal/stray.tmp", "meta/stray.tmp"] {
        let stray = file(&residual.files, path);
        assert_eq!(stray.class, FileClass::Other, "{path}");
        assert!(!stray.live, "{path} is reported as live state: {stray:?}");
        assert_eq!(stray.held, [HeldReason::Unknown], "{path}");
    }
    let live = file(&residual.files, "wal-2/stray.tmp");
    assert!(
        live.live,
        "an unknown file of the live generation is live state"
    );
    assert!(
        !residual.is_clean(),
        "the residue of an erased generation is not clean"
    );

    // a reclamation keeps them, and says so
    let kept = engine.reclaim(&ctx(), &NoGuard).expect("reclaimed");
    for path in ["wal/stray.tmp", "meta/stray.tmp"] {
        assert!(
            present(&rig, &format!("{DIR}/{path}")),
            "{path} was removed"
        );
        assert!(
            kept.held.iter().any(|f| f.path == path),
            "{path} is not in the held files: {:?}",
            kept.held
        );
    }
    assert!(!engine.residual().is_clean());
    engine.close().ok();
}

/// A process that dies at `point`: from there on no call of the disk takes effect.
struct DieAt {
    point: &'static str,
    state: Arc<ProbeState>,
}

impl CrashPoints for DieAt {
    fn hit(&self, point: &'static str) {
        if point == self.point {
            self.state.stop_at(self.state.ops() + 1);
        }
    }
}

/// The disk of `rig` after a power cycle, for a process that has not met any fault yet.
fn restarted(rig: &Rig) -> Rig {
    rig.disk.with(|d| d.crash(CrashPolicy::Lose));
    Rig {
        disk: rig.disk.clone(),
        state: ProbeState::new(),
        clock: rig.clock.clone(),
    }
}

/// An erasure that published its generation and died before it removed anything: the superseded files are all there.
fn erased_and_died(seed: u64) -> (Rig, Tenant) {
    let rig = Rig::new(seed);
    let (t, dead) = tenants();
    let engine = rig.open(&[S], limits(), 1);
    write_and_deny(&engine, &t, &dead);
    engine.close().expect("closed");
    let mut config = rig.config(&[S], limits(), 2);
    config.crash = SharedCrash::new(DieAt {
        point: "root_committed",
        state: rig.state.clone(),
    });
    let engine = Engine::open(config).unwrap_or_else(|e| panic!("open: {e}"));
    let erased = engine.erase(&ctx(), &admin(&t, 1), &NoGuard);
    assert!(
        erased.is_err(),
        "the process died, the erasure answered {erased:?}"
    );
    let _ = engine.close();
    let after = restarted(&rig);
    // the generation was published, and nothing of the old one was removed
    let found = scan(&sim_files(&after.disk, "data"), DEAD);
    assert!(
        !found.nowhere(),
        "the erased bytes are gone already: the crash point is not before the reclamation"
    );
    (after, t)
}

// obligation: O110-4 kind=production
#[test]
fn the_open_after_a_crash_between_the_root_commit_and_the_reclamation_removes_the_erased_bytes() {
    let (rig, t) = erased_and_died(921);
    let engine = rig.open(&[S], limits(), 3);
    let residual = engine.residual();
    assert!(
        residual.is_clean(),
        "the open left superseded files: {:?}",
        residual.superseded().map(|f| &f.path).collect::<Vec<_>>()
    );
    let found = scan(&sim_files(&rig.disk, "data"), DEAD);
    assert!(found.nowhere(), "erased bytes survive the open: {found:?}");
    let rows = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the retained rows");
    assert_eq!(rows.len(), 1);
    engine.close().ok();
}

/// A guard that holds the segments of the WAL (a legal hold).
struct HoldWal;

impl EraseGuard for HoldWal {
    fn veto(&self, _path: &str, class: FileClass) -> Option<String> {
        (class == FileClass::Wal).then(|| "legal hold".to_owned())
    }
}

// obligation: O110-4 kind=production
#[test]
fn the_reclamation_of_an_open_honours_the_guard_of_the_configuration() {
    let (rig, _) = erased_and_died(922);
    let mut config = rig.config(&[S], limits(), 3);
    config.erase_guard = Arc::new(HoldWal);
    let engine = Engine::open(config).unwrap_or_else(|e| panic!("open: {e}"));
    let residual = engine.residual();
    // what the guard holds is reported held, with its reason, and is still there; everything else went
    let held: Vec<&ResidualFile> = residual.superseded().collect();
    assert!(!held.is_empty(), "the guard held nothing");
    for f in &held {
        assert_eq!(f.class, FileClass::Wal, "{f:?}");
        assert_eq!(
            f.held,
            [HeldReason::Guard("legal hold".to_owned())],
            "{f:?}"
        );
        assert!(present(&rig, &format!("{DIR}/{}", f.path)), "{f:?}");
    }
    // the hold ends: the next reclamation removes them
    let report = engine.reclaim(&ctx(), &NoGuard).expect("reclaimed");
    assert!(report.held.is_empty(), "{report:?}");
    assert!(engine.residual().is_clean());
    assert!(scan(&sim_files(&rig.disk, "data"), DEAD).nowhere());
    engine.close().ok();
}
