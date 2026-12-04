//! Acknowledged data is never opened as an empty domain (G2; row `O110-12`, with `R11-1`): the creation of a domain
//! writes a durable creation-complete mark last; an open that finds the mark but lost the root, `CURRENT`, the log or the
//! metadata, or finds a contradiction between them, refuses `corrupt` and deletes nothing; only a domain without the
//! mark (a creation that never finished: nothing was acknowledged from it) is created again. Every case runs on the
//! simulator and on real files.

mod common;
mod erase_support;
mod group_support;
mod read_support;

use std::path::Path;

use erase_support::*;
use group_support::*;
use sp_model::{Code, Fault, Outcome};
use sp_sim::{Disk, DiskError};
use sp_storage::engine::{Engine, EngineConfig};

const S: u16 = 30;
const DIR: &str = "data/g30";

/// What a test needs of a medium: the engine over it, and its files by path relative to its root (`data/g30/...`).
trait Medium {
    /// Opens the engine (incarnation `inc`), writes batches `batches` of the tenant, closes it.
    fn populate(&self, inc: u64, batches: std::ops::RangeInclusive<u64>);
    /// Opens the engine and closes it: the refusal, or nothing.
    fn open(&self, inc: u64) -> Result<(), Fault>;
    /// Opens the engine (incarnation `inc`), seals everything applied with a cut, closes it.
    fn cut(&self, inc: u64);
    /// Opens the engine (incarnation `inc`), counts the rows of the tenant and closes it.
    fn rows(&self, inc: u64) -> usize;
    fn files(&self) -> Vec<(String, Vec<u8>)>;
    fn remove(&self, rel: &str);
    fn write(&self, rel: &str, bytes: &[u8]);
}

fn put_all<X>(engine: &Engine<X>, batches: std::ops::RangeInclusive<u64>)
where
    X: sp_durablefs::DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let t = Tenant::new();
    for no in batches {
        let record = marked(&t, slot(S), KEEP, no as usize, no as i64);
        let outcome = engine.append(
            &ctx(),
            &t.scope(),
            &batch(&t, slot(S), no, no, vec![record]),
        );
        assert!(
            matches!(outcome, Outcome::Applied(_)),
            "batch {no}: {outcome:?}"
        );
    }
}

struct Sim(Rig);

impl Medium for Sim {
    fn populate(&self, inc: u64, batches: std::ops::RangeInclusive<u64>) {
        let engine = self.0.open(&[S], limits(), inc);
        put_all(&engine, batches);
        engine.close().expect("closed");
    }
    fn cut(&self, inc: u64) {
        let engine = self.0.open(&[S], limits(), inc);
        engine.cut_now(&ctx(), slot(S)).expect("a cut");
        engine.close().expect("closed");
    }
    fn rows(&self, inc: u64) -> usize {
        let engine = self.0.open(&[S], limits(), inc);
        let rows = read_bodies(&engine, &Tenant::new(), i64::MIN, i64::MAX).expect("the rows");
        engine.close().expect("closed");
        rows.len()
    }
    fn open(&self, inc: u64) -> Result<(), Fault> {
        let engine = Engine::open(self.0.config(&[S], limits(), inc))?;
        engine.close().ok();
        Ok(())
    }
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        sim_files(&self.0.disk, "data")
    }
    fn remove(&self, rel: &str) {
        self.0.disk.with(|d| match Disk::remove(d, Path::new(rel)) {
            Ok(()) | Err(DiskError::NotFound) => {}
            Err(e) => panic!("remove {rel}: {e:?}"),
        });
    }
    fn write(&self, rel: &str, bytes: &[u8]) {
        self.0.disk.with(|d| {
            let _ = Disk::remove(d, Path::new(rel));
            let file = d.create(Path::new(rel)).expect("create");
            d.write_all_at(file, 0, bytes).expect("write");
            d.sync_data(file).expect("sync");
        });
    }
}

#[cfg(target_os = "linux")]
struct Real(std::path::PathBuf);

#[cfg(target_os = "linux")]
impl Real {
    fn config(&self, inc: u64) -> EngineConfig<sp_durablefs::LinuxDisk> {
        let root = self.0.clone();
        EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| {
                sp_durablefs::LinuxDisk::new(&root).expect("a disk on the scratch directory")
            }),
            clock: clock(),
            slots: vec![slot(S)],
            limits: limits(),
            incarnation: inc,
            crash: sp_storage::store::SharedCrash::none(),
            reads: sp_storage::scan::ReadLimits::default(),
            erase_guard: std::sync::Arc::new(sp_storage::erase_guard::NoGuard),
            on_reply: None,
        }
    }
}

#[cfg(target_os = "linux")]
impl Medium for Real {
    fn populate(&self, inc: u64, batches: std::ops::RangeInclusive<u64>) {
        let engine = Engine::open(self.config(inc)).unwrap_or_else(|e| panic!("open: {e}"));
        put_all(&engine, batches);
        engine.close().expect("closed");
    }
    fn cut(&self, inc: u64) {
        let engine = Engine::open(self.config(inc)).unwrap_or_else(|e| panic!("open: {e}"));
        engine.cut_now(&ctx(), slot(S)).expect("a cut");
        engine.close().expect("closed");
    }
    fn rows(&self, inc: u64) -> usize {
        let engine = Engine::open(self.config(inc)).unwrap_or_else(|e| panic!("open: {e}"));
        let rows = read_bodies(&engine, &Tenant::new(), i64::MIN, i64::MAX).expect("the rows");
        engine.close().expect("closed");
        rows.len()
    }
    fn open(&self, inc: u64) -> Result<(), Fault> {
        let engine = Engine::open(self.config(inc))?;
        engine.close().ok();
        Ok(())
    }
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        let prefix = format!("{}/", self.0.to_string_lossy().replace('\\', "/"));
        fs_files(&self.0.join("data"))
            .into_iter()
            .map(|(path, bytes)| {
                (
                    path.strip_prefix(&prefix).unwrap_or(&path).to_owned(),
                    bytes,
                )
            })
            .collect()
    }
    fn remove(&self, rel: &str) {
        let _ = std::fs::remove_file(self.0.join(rel));
    }
    fn write(&self, rel: &str, bytes: &[u8]) {
        std::fs::write(self.0.join(rel), bytes).expect("write");
    }
}

fn under(files: &[(String, Vec<u8>)], prefix: &str) -> Vec<(String, Vec<u8>)> {
    files
        .iter()
        .filter(|(path, _)| path.starts_with(prefix))
        .cloned()
        .collect()
}

/// The root file the live `CURRENT` names: the highest `root-<n>`.
fn root_file(files: &[(String, Vec<u8>)]) -> String {
    files
        .iter()
        .map(|(path, _)| path.as_str())
        .filter(|path| {
            path.strip_prefix(&format!("{DIR}/root-"))
                .is_some_and(|n| n.parse::<u64>().is_ok())
        })
        .max_by_key(|path| {
            path[format!("{DIR}/root-").len()..]
                .parse::<u64>()
                .unwrap_or(0)
        })
        .expect("a root file")
        .to_owned()
}

/// A refusing open deletes nothing: every file it found is still there (recovery may sync or rewrite a file in place,
/// and the refusal is not an invitation to remove what was left).
fn assert_nothing_deleted(m: &dyn Medium, lost: &[(String, Vec<u8>)], what: &str) {
    let after: Vec<String> = m.files().into_iter().map(|(path, _)| path).collect();
    for (path, _) in lost {
        assert!(
            after.contains(path),
            "{what}: the refusing open deleted {path}"
        );
    }
}

/// Seeds a domain, loses something of it, and asks for the open: it refuses `corrupt` and changes no file.
type Loss<'a> = &'a dyn Fn(&dyn Medium, &[(String, Vec<u8>)]);

fn refused_after(m: &dyn Medium, what: &str, lose: Loss<'_>) {
    m.populate(1, 1..=3);
    let before = m.files();
    lose(m, &before);
    let lost = m.files();
    assert_ne!(lost, before, "{what}: nothing was lost");
    let refusal = match m.open(2) {
        Err(fault) => fault,
        Ok(()) => panic!("{what}: an open served a domain that lost its durable authority"),
    };
    assert_eq!(refusal.code(), Code::Corrupt, "{what}: {refusal:?}");
    assert_nothing_deleted(m, &lost, what);
}

fn run_all(make: &dyn Fn(u64) -> Box<dyn Medium>) {
    refused_after(&*make(1), "CURRENT lost", &|m, _| {
        m.remove(&format!("{DIR}/CURRENT"));
    });
    refused_after(&*make(2), "root lost", &|m, files| {
        m.remove(&root_file(files))
    });
    refused_after(&*make(3), "log lost", &|m, files| {
        for (path, _) in under(files, &format!("{DIR}/wal/")) {
            m.remove(&path);
        }
    });
    refused_after(&*make(4), "frontier lost", &|m, _| {
        m.remove(&format!("{DIR}/wal/frontier"));
    });
}

/// The log is older than the metadata and the sealed cut that were made after it (a rolled-back log).
fn rolled_back_log(m: &dyn Medium) {
    m.populate(1, 1..=2);
    let old = under(&m.files(), &format!("{DIR}/wal/"));
    m.populate(2, 3..=4);
    let current = m.files();
    for (path, _) in under(&current, &format!("{DIR}/wal/")) {
        m.remove(&path);
    }
    for (path, bytes) in &old {
        m.write(path, bytes);
    }
    let lost = m.files();
    let refusal = match m.open(3) {
        Err(fault) => fault,
        Ok(()) => panic!("an open served a log older than the metadata over it"),
    };
    assert_eq!(refusal.code(), Code::Corrupt, "{refusal:?}");
    assert_nothing_deleted(m, &lost, "a log older than the metadata");
}

/// A domain whose creation never finished (no creation-complete mark, no `CURRENT`) holds nothing anyone was told about:
/// it is created again.
fn created_again_without_the_mark(m: &dyn Medium) {
    m.populate(1, 1..=2);
    m.remove(&format!("{DIR}/CURRENT"));
    m.remove(&format!("{DIR}/CREATED"));
    m.open(2)
        .expect("a domain that never finished its creation is created again");
}

// obligation: O110-12 kind=production
#[test]
fn an_open_never_creates_an_empty_domain_over_lost_acknowledged_data_on_the_simulator() {
    run_all(&|seed| Box::new(Sim(Rig::new(930 + seed))));
}

// obligation: O110-12 kind=production
#[test]
fn an_open_refuses_a_log_older_than_its_metadata_on_the_simulator() {
    rolled_back_log(&Sim(Rig::new(940)));
}

// obligation: O110-12 kind=production
#[test]
fn a_domain_whose_creation_never_finished_is_created_again_on_the_simulator() {
    created_again_without_the_mark(&Sim(Rig::new(941)));
}

// obligation: O110-12 kind=production
#[test]
fn an_open_never_creates_an_empty_domain_over_lost_acknowledged_data_on_real_files() {
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        run_all(&|seed| Box::new(Real(common::scratch(&format!("domain-loss-{seed}")))));
    }
}

// obligation: O110-12 kind=production
#[test]
fn an_open_refuses_a_log_older_than_its_metadata_on_real_files() {
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        rolled_back_log(&Real(common::scratch("domain-loss-rollback")));
    }
}

// obligation: O110-12 kind=production
#[test]
fn a_domain_whose_creation_never_finished_is_created_again_on_real_files() {
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        created_again_without_the_mark(&Real(common::scratch("domain-loss-created")));
    }
}

/// Derived state (rulings R-20, R-22): metadata that is missing is rebuilt from the complete authoritative source (here
/// the whole log from index 0), never taken for a lost domain.
fn lost_metadata_is_rebuilt(m: &dyn Medium) {
    m.populate(1, 1..=3);
    m.remove(&format!("{DIR}/meta/meta.redb"));
    m.open(2)
        .expect("missing metadata is rebuilt from the complete log");
    assert!(
        m.files()
            .iter()
            .any(|(path, _)| path == &format!("{DIR}/meta/meta.redb")),
        "the metadata database was not rebuilt"
    );
}

// obligation: O110-12 kind=production
#[test]
fn a_lost_metadata_database_is_rebuilt_from_the_complete_log_on_the_simulator() {
    lost_metadata_is_rebuilt(&Sim(Rig::new(950)));
}

// obligation: O110-12 kind=production
#[test]
fn a_lost_metadata_database_is_rebuilt_from_the_complete_log_on_real_files() {
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        lost_metadata_is_rebuilt(&Real(common::scratch("domain-loss-meta")));
    }
}

/// A metadata database rebuilt from the log applies again entries a cut sealed already (the cut moved their rows into
/// sealed segments): the rows stay in the segments and do not enter the window a second time, so each row is read once,
/// including the row of the last sealed entry.
fn lost_metadata_over_sealed_entries(m: &dyn Medium) {
    m.populate(1, 1..=3);
    m.cut(2);
    assert_eq!(m.rows(3), 3, "the rows before the loss");
    m.remove(&format!("{DIR}/meta/meta.redb"));
    assert_eq!(
        m.rows(4),
        3,
        "each row is read once after the rebuild: the sealed rows are not in the window again"
    );
}

// obligation: O110-12 kind=production
#[test]
fn a_metadata_database_rebuilt_over_sealed_entries_does_not_read_their_rows_twice_on_the_simulator()
{
    lost_metadata_over_sealed_entries(&Sim(Rig::new(951)));
}

// obligation: O110-12 kind=production
#[test]
fn a_metadata_database_rebuilt_over_sealed_entries_does_not_read_their_rows_twice_on_real_files() {
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        lost_metadata_over_sealed_entries(&Real(common::scratch("domain-loss-sealed")));
    }
}
