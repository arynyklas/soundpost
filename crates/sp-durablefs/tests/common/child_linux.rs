//! The Linux body of the crash child (see `common::child`): the scenarios over a `LinuxDisk`.

use std::path::Path;

use sp_durablefs::{
    DurableDisk, GenerationRoot, HookCrash, LinuxDisk, MutableFile, Publication, child_scenario,
    read_file, replace_atomically, replace_atomically_with, report_result, sealed_path,
};
use sp_sim::{Disk, DiskError};

/// Deterministic content: the parent and the child agree on it without exchanging it.
fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i % 251) as u8).wrapping_mul(31).wrapping_add(tag))
        .collect()
}

fn old_content() -> Vec<u8> {
    pattern(1, 9000)
}

fn new_content() -> Vec<u8> {
    pattern(2, 12000)
}

fn files_of(generation: u64) -> Option<Vec<(String, Vec<u8>)>> {
    match generation {
        1 => Some(vec![
            (sealed_path(1, "seg-1"), pattern(11, 3000)),
            (sealed_path(1, "snap"), pattern(12, 100)),
        ]),
        2 => Some(vec![
            (sealed_path(1, "seg-1"), pattern(11, 3000)),
            (sealed_path(2, "seg-2"), pattern(13, 9000)),
        ]),
        _ => None,
    }
}

fn write_staged(disk: &mut LinuxDisk, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file = disk.create(path).map_err(|e| e.to_string())?;
    let result = disk.write_all_at(file, 0, bytes);
    disk.close(file);
    result.map_err(|e| e.to_string())
}

fn replace(root: &str, point: &str) -> Result<(), String> {
    let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let dir = Path::new("d");
    replace_atomically(&mut disk, dir, "f", &old_content()).map_err(|e| e.to_string())?;
    let hook = HookCrash::new(point, std::io::stdout());
    replace_atomically_with(&mut disk, &hook, dir, "f", &new_content())
        .map_err(|e| e.to_string())?;
    Err(format!("the point {point:?} was never reached"))
}

fn replace_check(root: &str) -> Result<String, String> {
    let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    match read_file(&mut disk, Path::new("d/f")) {
        Err(DiskError::NotFound) => Ok("absent".to_owned()),
        Err(e) => Err(e.to_string()),
        Ok(bytes) if bytes == old_content() => Ok("old".to_owned()),
        Ok(bytes) if bytes == new_content() => Ok("new".to_owned()),
        Ok(_) => Ok("torn".to_owned()),
    }
}

fn generation(root: &str, point: &str) -> Result<(), String> {
    let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let dir = Path::new("dom");
    let mut first = GenerationRoot::new(dir, "dom");
    if first
        .current(&mut disk)
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("the domain is not empty".to_owned());
    }
    for (path, bytes) in files_of(1).ok_or("no files")? {
        write_staged(&mut disk, &dir.join(path), &bytes)?;
    }
    first
        .commit(&mut disk, 1, None, &Publication::default())
        .map_err(|e| e.to_string())?;

    let hook = HookCrash::new(point, std::io::stdout());
    let mut second = GenerationRoot::with_crash(dir, "dom", hook);
    second.current(&mut disk).map_err(|e| e.to_string())?;
    write_staged(
        &mut disk,
        &dir.join(sealed_path(2, "seg-2")),
        &pattern(13, 9000),
    )?;
    let publication = Publication {
        cut: 20,
        deny_generation: 1,
        mutable: vec![MutableFile {
            name: "wal-0".to_owned(),
            incarnation: 7,
            format_version: 1,
            initial_state: vec![1, 2, 3],
        }],
        keep: vec![sealed_path(1, "seg-1")],
    };
    second
        .commit(&mut disk, 2, Some(1), &publication)
        .map_err(|e| e.to_string())?;
    Err(format!("the point {point:?} was never reached"))
}

fn generation_check(root: &str) -> Result<String, String> {
    let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let mut domain = GenerationRoot::new("dom", "dom");
    let opened = match domain.current(&mut disk) {
        Ok(None) => return Ok("empty".to_owned()),
        Ok(Some(opened)) => opened,
        Err(e) => return Ok(format!("error: {e}")),
    };
    let n = opened.generation.generation;
    let Some(expected) = files_of(n) else {
        return Ok(format!("error: unexpected generation {n}"));
    };
    let mut sealed: Vec<&str> = opened
        .generation
        .sealed
        .iter()
        .map(|s| s.path.as_str())
        .collect();
    sealed.sort_unstable();
    let mut want: Vec<&str> = expected.iter().map(|(p, _)| p.as_str()).collect();
    want.sort_unstable();
    if sealed != want {
        return Ok(format!(
            "error: generation {n} lists {sealed:?}, expected {want:?}"
        ));
    }
    for (path, bytes) in &expected {
        match read_file(&mut disk, &Path::new("dom").join(path)) {
            Ok(got) if &got == bytes => {}
            Ok(_) => return Ok(format!("error: {path} has other content than staged")),
            Err(e) => return Ok(format!("error: {path}: {e}")),
        }
    }
    Ok(format!("generation={n} ok"))
}

/// Generation 1 of the race domain.
fn race_setup(root: &str) -> Result<(), String> {
    let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let mut domain = GenerationRoot::new("dom", "dom");
    domain.current(&mut disk).map_err(|e| e.to_string())?;
    domain
        .stage_file(&mut disk, 1, "seg", &pattern(5, 4000))
        .map_err(|e| e.to_string())?;
    domain
        .commit(&mut disk, 1, None, &Publication::default())
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// A hook that makes concurrent publishers overlap: at `staged_dirs_synced` (after a publisher passed its
/// compare-and-swap check, before it replaces `CURRENT`) it leaves a marker file and waits up to two seconds until
/// both publishers' markers exist. Unserialized publishers meet there; serialized ones never do, and the second
/// one is still waiting for the lock.
struct FileRendezvous {
    root: std::path::PathBuf,
    name: String,
}

impl sp_durablefs::CrashPoints for FileRendezvous {
    fn hit(&self, point: &'static str) {
        if point != "staged_dirs_synced" {
            return;
        }
        let _ = std::fs::write(self.root.join(format!("arrived-{}", self.name)), b"");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            let arrived = std::fs::read_dir(&self.root)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter(|e| e.file_name().to_string_lossy().starts_with("arrived-"))
                        .count()
                })
                .unwrap_or(0);
            if arrived >= 2 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// Opens the race domain at generation 1, stages generation `n` and commits it expecting generation 1. Answers `ok`,
/// `stale` (the compare-and-swap refused) or the error.
fn race(root: &str, n: &str, name: &str) -> String {
    let run = || -> Result<String, String> {
        let n: u64 = n.parse().map_err(|_| "bad generation".to_owned())?;
        let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let hook = FileRendezvous {
            root: std::path::PathBuf::from(root),
            name: name.to_owned(),
        };
        let mut domain = GenerationRoot::with_crash("dom", "dom", hook);
        domain.current(&mut disk).map_err(|e| e.to_string())?;
        domain
            .stage_file(&mut disk, n, name, &pattern(7, 3000))
            .map_err(|e| e.to_string())?;
        Ok(
            match domain.commit(&mut disk, n, Some(1), &Publication::default()) {
                Ok(_) => "ok".to_owned(),
                Err(sp_durablefs::Error::Stale { .. }) => "stale".to_owned(),
                Err(e) => format!("error: {e}"),
            },
        )
    };
    run().unwrap_or_else(|e| format!("error: {e}"))
}

/// Runs the scenario the environment names; does nothing when it names none (a normal test run).
pub fn run_from_env() {
    let Some(scenario) = child_scenario() else {
        return;
    };
    let parts: Vec<&str> = scenario.split('|').collect();
    match parts.as_slice() {
        ["replace", root, point] => {
            panic!("{}", replace(root, point).expect_err("never returns Ok"))
        }
        ["generation", root, point] => {
            panic!("{}", generation(root, point).expect_err("never returns Ok"))
        }
        ["replace-check", root] => report_result(&replace_check(root).expect("check")),
        ["generation-check", root] => report_result(&generation_check(root).expect("check")),
        ["race-setup", root] => {
            race_setup(root).expect("setup");
            report_result("ok");
        }
        ["race", root, n, name] => report_result(&race(root, n, name)),
        _ => panic!("unknown crash-child scenario {scenario:?}"),
    }
}
