//! `cargo xtask obligations campaign`: the seed campaigns of the registered `sim` suites (Task 1.9).
//!
//! Each registered test of a `sim` suite runs over the suite's campaign budget (`docs/obligations/suites.md`, the
//! `campaign` column), seeds `0..campaign`. The budget is split into disjoint shards, and each shard is one process of
//! the test's release binary with `SP_SIM_CAMPAIGN=<first>..<end>`, so a campaign uses every core and a failure names
//! the seed that failed (`SP_SIM_SEED=<seed> SP_SIM_SUITE=<suite>`, the repro line the simulator prints). A shard
//! counts only if the evidence record it wrote names its suite, the seeds of the shard, as many runs as seeds and the
//! source digest of the tree the campaign evaluates. The command exits non-zero on the first failing shard of any test
//! (the other tests finish) and prints one line per test.

use std::collections::VecDeque;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use crate::cargo_targets;
use crate::digest::source_digest;
use crate::obligations::{SimTest, cargo_program, sim_tests};
use crate::sha256;

const USAGE: &str =
    "usage: cargo xtask obligations campaign [--suite NAME]... [--jobs N] [--final-tree] [--root DIR]";

/// Shards per job and test: enough that a slow shard does not leave the other jobs idle at the end of a test.
const SHARDS_PER_JOB: u64 = 8;

/// `0..total` as at most `parts` disjoint, contiguous ranges that cover it exactly, their sizes differing by at
/// most one. Fewer ranges when `total < parts`; none for an empty `total`.
pub(crate) fn shards(total: u64, parts: u64) -> Vec<Range<u64>> {
    let parts = parts.clamp(1, total.max(1));
    let (size, extra) = (total / parts, total % parts);
    let mut out = Vec::new();
    let mut first = 0;
    for i in 0..parts {
        let end = first + size + u64::from(i < extra);
        if end > first {
            out.push(first..end);
        }
        first = end;
    }
    out
}

/// The test binary of a `--test <name>` target of `package`, built in release mode, as cargo reports it.
fn build(root: &Path, package: &str, target: &str) -> Result<PathBuf, String> {
    let output = Command::new(cargo_program())
        .current_dir(root)
        .args(["test", "--release", "--locked", "--offline", "-p", package])
        .args(["--test", target, "--no-run", "--message-format=json"])
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo test --release -p {package} --test {target} --no-run failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    // The compiler-artifact message of the test binary is the one whose `executable` is a path.
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .filter(|l| l.contains("\"reason\":\"compiler-artifact\""))
        .filter_map(|l| {
            let rest = l.split_once("\"executable\":\"")?.1;
            Some(PathBuf::from(rest.split_once('"')?.0))
        })
        .next_back()
        .ok_or_else(|| format!("cargo reported no executable for {package} --test {target}"))
}

/// One test of the campaign: its binary, its full test name and the shards to run.
struct Plan<'a> {
    test: &'a SimTest,
    exe: PathBuf,
    dir: PathBuf,
    full: String,
    shards: Vec<Range<u64>>,
    /// Shards neither run nor skipped yet; the worker that settles the last one prints the test's line.
    pending: AtomicUsize,
    failed: AtomicBool,
    runs: AtomicU64,
}

impl Plan<'_> {
    fn state(&self) -> (&'static str, u64) {
        let runs = self.runs.load(Ordering::SeqCst);
        let state = if self.failed.load(Ordering::SeqCst) {
            "FAILED"
        } else if runs == self.test.campaign {
            "ok"
        } else {
            "INCOMPLETE"
        };
        (state, runs)
    }

    fn line(&self) -> String {
        let (state, runs) = self.state();
        format!(
            "{state} {} {} runs={runs} of {}",
            self.test.suite, self.full, self.test.campaign
        )
    }
}

/// Runs one shard; `Ok(())` only if the test passed and its evidence record names exactly this shard.
fn run_shard(plan: &Plan, shard: &Range<u64>, digest: &str, record: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(record);
    let output = Command::new(&plan.exe)
        .current_dir(&plan.dir)
        .args(["--exact", &plan.full, "--test-threads=1"])
        .env("CARGO_MANIFEST_DIR", &plan.dir)
        .env("SP_BUILD_DIGEST", digest)
        .env("SP_SIM_EVIDENCE", record)
        .env("SP_SIM_CAMPAIGN", format!("{}..{}", shard.start, shard.end))
        .env_remove("SP_SIM_SEED")
        .env_remove("SP_SIM_SUITE")
        .output()
        .map_err(|e| format!("cannot run {}: {e}", plan.exe.display()))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let tail = || {
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(12)..].join("\n")
    };
    if !output.status.success() {
        return Err(format!("{}\n{}", output.status, tail()));
    }
    let want = format!(
        "suite={} runs={} seeds={}..{} digest={digest}",
        plan.test.suite,
        shard.end - shard.start,
        shard.start,
        shard.end
    );
    let got = std::fs::read_to_string(record).unwrap_or_default();
    let _ = std::fs::remove_file(record);
    if got.trim() == want {
        Ok(())
    } else {
        Err(format!(
            "the test passed but its evidence record is `{}`, not `{want}`",
            got.trim()
        ))
    }
}

/// The budget of a campaign on the tree the gate evaluates (ruling R-37): a third of the R-33 budget (30 minutes of
/// wall time become 10), and never fewer than 1,000 seeds.
pub(crate) fn final_tree_budget(campaign: u64) -> u64 {
    campaign.div_ceil(3).max(1000)
}

pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let mut suites: Vec<String> = Vec::new();
    let mut jobs = std::thread::available_parallelism().map_or(1, usize::from);
    let mut final_tree = false;
    let mut root = root.to_path_buf();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let value = |it: &mut std::slice::Iter<String>| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--suite" => suites.push(value(&mut it)?),
            "--jobs" => {
                jobs = value(&mut it)?
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("--jobs needs a positive number\n{USAGE}"))?;
            }
            "--final-tree" => final_tree = true,
            "--root" => root = PathBuf::from(value(&mut it)?),
            _ => return Err(USAGE.to_owned()),
        }
    }

    let mut tests = sim_tests(&root, &suites)?;
    if final_tree {
        for test in &mut tests {
            test.campaign = final_tree_budget(test.campaign);
        }
    }
    if tests.is_empty() {
        return Err("no registered sim test to run a campaign of".to_owned());
    }
    let digest = sha256::to_hex(&source_digest(&root).map_err(|e| e.to_string())?);
    let targets = cargo_targets::load(&root, &cargo_program())?;

    // Build each target once, then resolve every test to its binary and its full name.
    let mut binaries: Vec<((String, String), PathBuf)> = Vec::new();
    let mut plans: Vec<Plan> = Vec::new();
    for test in &tests {
        let target = targets.resolve(&test.file)?;
        let [flag, name] = target.selector.as_slice() else {
            return Err(format!("{} is not an integration test file", test.file));
        };
        if flag != "--test" {
            return Err(format!("{} is not an integration test file", test.file));
        }
        let key = (target.package.clone(), name.clone());
        let exe = match binaries.iter().find(|(k, _)| *k == key) {
            Some((_, exe)) => exe.clone(),
            None => {
                let exe = build(&root, &key.0, &key.1)?;
                binaries.push((key, exe.clone()));
                exe
            }
        };
        let mut parts = target.modules.clone();
        parts.push(test.path.clone());
        let package_dir = root.join("crates").join(&target.package);
        let shards = shards(test.campaign, jobs as u64 * SHARDS_PER_JOB);
        plans.push(Plan {
            test,
            exe,
            dir: if package_dir.is_dir() {
                package_dir
            } else {
                root.clone()
            },
            full: parts.join("::"),
            pending: AtomicUsize::new(shards.len()),
            shards,
            failed: AtomicBool::new(false),
            runs: AtomicU64::new(0),
        });
    }

    let scratch = std::env::temp_dir().join(format!("sp-campaign-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)
        .map_err(|e| format!("cannot create {}: {e}", scratch.display()))?;
    let queue: Mutex<VecDeque<(usize, Range<u64>)>> = Mutex::new(
        plans
            .iter()
            .enumerate()
            .flat_map(|(i, p)| p.shards.iter().cloned().map(move |s| (i, s)))
            .collect(),
    );
    let started = Instant::now();
    std::thread::scope(|scope| {
        for worker in 0..jobs {
            let (plans, queue, scratch, digest) = (&plans, &queue, &scratch, &digest);
            scope.spawn(move || {
                let record = scratch.join(format!("record-{worker}.txt"));
                loop {
                    let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                    let Some((i, shard)) = next else { break };
                    let plan = &plans[i];
                    if !plan.failed.load(Ordering::SeqCst) {
                        match run_shard(plan, &shard, digest, &record) {
                            Ok(()) => {
                                plan.runs
                                    .fetch_add(shard.end - shard.start, Ordering::SeqCst);
                            }
                            Err(report) => {
                                plan.failed.store(true, Ordering::SeqCst);
                                eprintln!(
                                    "FAIL {} {} seeds {}..{}:\n{report}",
                                    plan.test.suite, plan.full, shard.start, shard.end
                                );
                            }
                        }
                    }
                    if plan.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
                        eprintln!(
                            "{} ({:.0} s into the campaign)",
                            plan.line(),
                            started.elapsed().as_secs_f64()
                        );
                    }
                }
            });
        }
    });
    let _ = std::fs::remove_dir_all(&scratch);

    let lines: Vec<String> = plans.iter().map(Plan::line).collect();
    let failed = lines.iter().filter(|l| !l.starts_with("ok ")).count();
    let summary = format!(
        "{}\ncampaign over {} tests, {jobs} jobs, digest {digest}, {:.0} s: {} failed",
        lines.join("\n"),
        plans.len(),
        started.elapsed().as_secs_f64(),
        failed
    );
    if failed == 0 {
        Ok(summary)
    } else {
        Err(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::{final_tree_budget, shards};

    // obligation: I-camp-9
    #[test]
    fn the_final_tree_budget_is_a_third_of_the_campaign_and_at_least_a_thousand_seeds() {
        assert_eq!(final_tree_budget(780_000_000), 260_000_000);
        assert_eq!(final_tree_budget(10_000), 3334);
        assert_eq!(final_tree_budget(1_500), 1000);
        assert_eq!(final_tree_budget(1), 1000);
    }

    // obligation: I-oblig-15
    #[test]
    fn shards_are_disjoint_contiguous_and_cover_the_budget_exactly() {
        for (total, parts) in [
            (100_000, 128),
            (7, 128),
            (1, 1),
            (10, 3),
            (128, 128),
            (129, 128),
        ] {
            let out = shards(total, parts);
            assert!(out.len() as u64 <= parts, "{total}/{parts}");
            assert_eq!(out.first().map(|s| s.start), Some(0), "{total}/{parts}");
            assert_eq!(out.last().map(|s| s.end), Some(total), "{total}/{parts}");
            for pair in out.windows(2) {
                assert_eq!(pair[0].end, pair[1].start, "{total}/{parts}: {out:?}");
            }
            let sizes: Vec<u64> = out.iter().map(|s| s.end - s.start).collect();
            let (min, max) = (sizes.iter().min().unwrap(), sizes.iter().max().unwrap());
            assert!(*min >= 1 && max - min <= 1, "{total}/{parts}: {sizes:?}");
        }
        assert!(shards(0, 8).is_empty());
    }
}
