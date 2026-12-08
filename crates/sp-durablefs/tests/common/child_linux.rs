//! The Linux body of the crash child (see `common::child`): the scenarios over a `LinuxDisk`.

use std::path::Path;

use sp_durablefs::{
    CrashPoints, Domain, GenerationRoot, HookCrash, LinuxDisk, MutableFile, Publication,
    child_scenario, read_file, replace_atomically, replace_atomically_with, report_result,
    sealed_path,
};
use sp_sim::DiskError;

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
    let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let mut first = Domain::open(disk, "dom")
        .and_then(|d| GenerationRoot::open(d.disk(), "dom"))
        .map_err(|e| e.to_string())?;
    if first.current().map_err(|e| e.to_string())?.is_some() {
        return Err("the domain is not empty".to_owned());
    }
    first
        .stage_file(1, "seg-1", &pattern(11, 3000))
        .map_err(|e| e.to_string())?;
    first
        .stage_file(1, "snap", &pattern(12, 100))
        .map_err(|e| e.to_string())?;
    first
        .commit(1, None, &Publication::default())
        .map_err(|e| e.to_string())?;
    let disk = first.into_disk(); // one owner at a time

    let hook = HookCrash::new(point, std::io::stdout());
    let mut second =
        GenerationRoot::open_with_crash(disk, "dom", hook).map_err(|e| e.to_string())?;
    second.current().map_err(|e| e.to_string())?;
    second
        .stage_file(2, "seg-2", &pattern(13, 9000))
        .map_err(|e| e.to_string())?;
    let publication = Publication {
        cut: 20,
        deny_generation: 1,
        mutable: vec![MutableFile {
            name: "wal-0".to_owned(),
            incarnation: 7,
            format_version: 1,
            initial_state: vec![1, 2, 3],
        }],
        remove: vec![sealed_path(1, "snap")],
    };
    second
        .commit(2, Some(1), &publication)
        .map_err(|e| e.to_string())?;
    Err(format!("the point {point:?} was never reached"))
}

fn generation_check(root: &str) -> Result<String, String> {
    let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let mut domain = Domain::open(disk, "dom")
        .and_then(|d| GenerationRoot::open(d.disk(), "dom"))
        .map_err(|e| e.to_string())?;
    let opened = match domain.current() {
        Ok(None) => return Ok("empty".to_owned()),
        Ok(Some(opened)) => opened,
        Err(e) => return Ok(format!("error: {e}")),
    };
    let mut disk = domain.into_disk();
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

/// The file `seg-<g>` of generation `g` of the merge scenario.
fn merge_file(g: u64) -> (String, Vec<u8>) {
    (
        sealed_path(g, &format!("seg-{g}")),
        pattern(20 + g as u8, 2000 + 100 * g as usize),
    )
}

/// Four commits of one file each (generations 1 to 4), then the merge of their four manifest segments as generation 5,
/// during which the process is killed at `point`.
fn merge(root: &str, point: &str) -> Result<(), String> {
    let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let mut first = Domain::open(disk, "dom")
        .and_then(|d| GenerationRoot::open(d.disk(), "dom"))
        .map_err(|e| e.to_string())?;
    if first.current().map_err(|e| e.to_string())?.is_some() {
        return Err("the domain is not empty".to_owned());
    }
    for g in 1..=4u64 {
        first
            .stage_file(g, &format!("seg-{g}"), &merge_file(g).1)
            .map_err(|e| e.to_string())?;
        first
            .commit(
                g,
                g.checked_sub(1).filter(|p| *p > 0),
                &Publication {
                    cut: g,
                    ..Publication::default()
                },
            )
            .map_err(|e| e.to_string())?;
    }
    let disk = first.into_disk(); // one owner at a time

    let hook = HookCrash::new(point, std::io::stdout());
    let mut second =
        GenerationRoot::open_with_crash(disk, "dom", hook).map_err(|e| e.to_string())?;
    second.current().map_err(|e| e.to_string())?;
    second
        .merge_manifest(5, Some(4))
        .map_err(|e| e.to_string())?;
    Err(format!("the point {point:?} was never reached"))
}

/// The reopened domain of the merge scenario: generation 4 (four manifest segments) or 5 (one), with the four files.
fn merge_check(root: &str) -> Result<String, String> {
    let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
    let mut domain = Domain::open(disk, "dom")
        .and_then(|d| GenerationRoot::open(d.disk(), "dom"))
        .map_err(|e| e.to_string())?;
    let opened = match domain.current() {
        Ok(None) => return Ok("empty".to_owned()),
        Ok(Some(opened)) => opened,
        Err(e) => return Ok(format!("error: {e}")),
    };
    let mut disk = domain.into_disk();
    let n = opened.generation.generation;
    let segments = match n {
        4 => 4,
        5 => 1,
        _ => return Ok(format!("error: unexpected generation {n}")),
    };
    if opened.generation.manifest.len() != segments {
        return Ok(format!(
            "error: generation {n} has {} manifest segments, expected {segments}",
            opened.generation.manifest.len()
        ));
    }
    let mut sealed: Vec<&str> = opened
        .generation
        .sealed
        .iter()
        .map(|s| s.path.as_str())
        .collect();
    sealed.sort_unstable();
    let expected: Vec<(String, Vec<u8>)> = (1..=4u64).map(merge_file).collect();
    let want: Vec<&str> = expected.iter().map(|(p, _)| p.as_str()).collect();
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

/// Opens the domain `dom` and holds it until the file `release` appears in the root: the owner a second process
/// must not be able to replace. Leaves `owner-open` when it owns the domain.
fn own(root: &str) -> String {
    let run = || -> Result<String, String> {
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let mut domain = Domain::open(disk, "dom")
            .and_then(|d| GenerationRoot::open(d.disk(), "dom"))
            .map_err(|e| e.to_string())?;
        domain.current().map_err(|e| e.to_string())?;
        let root = std::path::Path::new(root);
        std::fs::write(root.join("owner-open"), b"").map_err(|e| e.to_string())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !root.join("release").exists() {
            if std::time::Instant::now() > deadline {
                return Err("nobody released the owner".to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok("done".to_owned())
    };
    run().unwrap_or_else(|e| format!("error: {e}"))
}

/// Tries to open the domain `dom`: answers `owned` when another owner holds it.
fn open_domain(root: &str) -> String {
    let run = || -> Result<String, String> {
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        Ok(
            match Domain::open(disk, "dom").and_then(|d| GenerationRoot::open(d.disk(), "dom")) {
                Ok(_) => "opened".to_owned(),
                Err(sp_durablefs::Error::Owned) => "owned".to_owned(),
                Err(e) => format!("error: {e}"),
            },
        )
    };
    run().unwrap_or_else(|e| format!("error: {e}"))
}

/// Tries to open the domain at `dir`: `opened`, `owned` when another owner holds it, `refused` for any other
/// refusal (a domain nested in or around another one), `error: ..` for anything else.
fn open_at(root: &str, dir: &str) -> String {
    let run = || -> Result<String, String> {
        let disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        Ok(match Domain::open(disk, dir) {
            Ok(_) => "opened".to_owned(),
            Err(sp_durablefs::Error::Owned) => "owned".to_owned(),
            Err(_) => "refused".to_owned(),
        })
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
        ["merge", root, point] => panic!("{}", merge(root, point).expect_err("never returns Ok")),
        ["merge-check", root] => report_result(&merge_check(root).expect("check")),
        ["own", root] => report_result(&own(root)),
        ["open", root] => report_result(&open_domain(root)),
        ["open-at", root, dir] => report_result(&open_at(root, dir)),
        // a hook that nobody kills: it ends the process itself, with status 124, after the limit
        ["blocked", millis] => {
            let limit = std::time::Duration::from_millis(millis.parse().expect("milliseconds"));
            HookCrash::new("blocked", std::io::stdout())
                .with_limit(limit)
                .hit("blocked");
            panic!("the hook returned");
        }
        _ => panic!("unknown crash-child scenario {scenario:?}"),
    }
}
