//! Named crash points and the process-kill harness.
//!
//! Code that must survive a crash calls [`CrashPoints::hit`] at the points where a crash is interesting (after a
//! temporary file was written, after the rename, ...). In production the hook is [`NoCrash`], a no-op the compiler
//! removes. A test builds a child process whose hook is [`HookCrash`]: at the armed point the child writes the point
//! name to its standard output (a pipe to the parent) and blocks forever. The parent ([`KillHarness`]) reads the name,
//! SIGKILLs the child while it is blocked there and starts a fresh process that reopens the files.
//!
//! This is evidence of kind `process-kill`: it proves that the files left by a process that died at that point are
//! consistent when the next process opens them. It does not prove power loss (the page cache survives a killed
//! process); the simulator covers power loss at every operation boundary and the sysrq drills cover real power loss.
//!
//! A suite that uses this harness registers as `process-kill` in `docs/obligations/suites.md` and its tests cite
//! `kind=process-kill suite=<name>`.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// The crash points of [`crate::replace_atomically_with`], in the order they are hit.
pub const REPLACE_POINTS: [&str; 4] = ["temp_written", "temp_synced", "renamed", "dir_synced"];

/// The crash points of [`crate::GenerationRoot::commit`] (and of [`crate::GenerationRoot::merge_manifest`]), in the
/// order they are hit. `manifest_written` is hit after the generation's manifest segment (if it has one) is written and
/// its directory entry synced.
pub const GENERATION_POINTS: [&str; 6] = [
    "staged_files_synced",
    "staged_dirs_synced",
    "manifest_written",
    "root_written",
    "current_replaced",
    "current_dir_synced",
];

/// How long the parent waits for the child to reach the armed point.
const REACH_TIMEOUT: Duration = Duration::from_secs(60);

/// A place where a test may stop the process.
pub trait CrashPoints {
    /// Called when execution reaches the named point.
    fn hit(&self, point: &'static str);
}

/// The production hook: nothing happens.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCrash;

impl CrashPoints for NoCrash {
    #[inline]
    fn hit(&self, _point: &'static str) {}
}

impl<T: CrashPoints + ?Sized> CrashPoints for &T {
    fn hit(&self, point: &'static str) {
        (**self).hit(point);
    }
}

/// How long a [`HookCrash`] child stays blocked at its point when nobody kills it. The parent of a crash child kills it
/// within moments; a parent that was itself killed (a test run that timed out) would otherwise leave the child blocked
/// for good.
pub const BLOCK_LIMIT: Duration = Duration::from_secs(300);

/// The test hook: at the armed point it writes the point name and a newline to `notify`, flushes, and blocks (the
/// parent kills the process while it is blocked here; one nobody kills ends itself with status 124 after
/// [`BLOCK_LIMIT`]). Every other point passes.
pub struct HookCrash<W: Write + Send> {
    point: String,
    occurrence: usize,
    seen: AtomicUsize,
    notify: Mutex<W>,
    limit: Duration,
}

impl<W: Write + Send> HookCrash<W> {
    /// Blocks at the first hit of `point`.
    pub fn new(point: &str, notify: W) -> HookCrash<W> {
        HookCrash::at_occurrence(point, 1, notify)
    }

    /// Blocks at the `occurrence`-th (1-based) hit of `point`.
    ///
    /// # Panics
    ///
    /// If `occurrence` is 0.
    pub fn at_occurrence(point: &str, occurrence: usize, notify: W) -> HookCrash<W> {
        assert!(occurrence >= 1, "occurrences are counted from 1");
        HookCrash {
            point: point.to_owned(),
            occurrence,
            seen: AtomicUsize::new(0),
            notify: Mutex::new(notify),
            limit: BLOCK_LIMIT,
        }
    }

    /// The same hook, ending its process after `limit` instead of [`BLOCK_LIMIT`] when nobody kills it.
    pub fn with_limit(mut self, limit: Duration) -> HookCrash<W> {
        self.limit = limit;
        self
    }
}

impl<W: Write + Send> CrashPoints for HookCrash<W> {
    fn hit(&self, point: &'static str) {
        if point != self.point || self.seen.fetch_add(1, Ordering::SeqCst) + 1 != self.occurrence {
            return;
        }
        {
            let mut out = self.notify.lock().unwrap_or_else(PoisonError::into_inner);
            // If the parent is gone the write fails; the process then blocks until its limit, and ends itself. The
            // leading newline ends a half-written line of the test harness (`test <name> ... `), so the point name
            // is a line of its own.
            let _ = writeln!(out, "\n{point}");
            let _ = out.flush();
        }
        let until = Instant::now() + self.limit;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                std::process::exit(124);
            }
            std::thread::park_timeout(left);
        }
    }
}

/// The environment variable that names the scenario a re-executed test binary runs as the crash child. Unset in a
/// normal run, so the child entry test does nothing there.
pub const CHILD_ENV: &str = "SP_DURABLEFS_CHILD";

/// A line of the child's standard output that carries the answer of a run-to-completion scenario.
pub const RESULT_PREFIX: &str = "SPRESULT: ";

/// The scenario this process was started for, if it is a crash child ([`CHILD_ENV`]).
pub fn child_scenario() -> Option<String> {
    std::env::var(CHILD_ENV).ok().filter(|s| !s.is_empty())
}

/// Child side of [`KillHarness::run`]: prints the answer of the scenario on a line of its own (the test harness
/// leaves a half-written `test <name> ... ` line before it).
pub fn report_result(result: &str) {
    println!("\n{RESULT_PREFIX}{result}");
}

/// Runs the crash child: kills it at a named point, or runs it to completion in a fresh process.
///
/// The child is the running test binary itself, re-executed with `--exact <entry> --ignored --nocapture`, where
/// `entry` is an `#[ignore]`d test that reads [`child_scenario`] and runs the scenario (with a [`HookCrash`] for a
/// kill run). No separate binary is built, so the crate stays a library in the release plan. The scenario text is
/// the child's only input; the answer of a completed run is one [`RESULT_PREFIX`] line (the test harness prints its
/// own lines around it, which are ignored).
#[derive(Clone, Debug)]
pub struct KillHarness {
    program: PathBuf,
    args: Vec<String>,
}

impl KillHarness {
    /// Re-executes the running test binary, running only the test `entry`.
    pub fn reexec(entry: &str) -> std::io::Result<KillHarness> {
        Ok(KillHarness {
            program: std::env::current_exe()?,
            args: [
                entry,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ]
            .map(str::to_owned)
            .to_vec(),
        })
    }

    fn command(&self, scenario: &str) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .env(CHILD_ENV, scenario)
            .stdin(Stdio::null());
        command
    }

    /// Starts the child for `scenario`, waits until it reports `point` (its [`HookCrash`] blocks there), SIGKILLs it
    /// while it is blocked and reaps it. Fails if the child exits before reporting the point, or does not reach it
    /// within 60 seconds.
    pub fn kill_at(&self, scenario: &str, point: &str) -> std::io::Result<()> {
        self.kill_at_seen(scenario, point).map(|_| ())
    }

    /// [`KillHarness::kill_at`], returning every line the child printed before it reported `point`, in order: a
    /// parent-side witness of what the child had done (a reply it sent, for instance) when it was killed.
    pub fn kill_at_seen(&self, scenario: &str, point: &str) -> std::io::Result<Vec<String>> {
        let mut child = self
            .command(scenario)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("the child has no standard output"))?;
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                // The receiver is gone after a timeout or a match; nothing to report to.
                if sender.send(line).is_err() {
                    break;
                }
            }
        });

        let deadline = Instant::now() + REACH_TIMEOUT;
        let mut seen = Vec::new();
        let verdict = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(left) {
                Ok(Ok(line)) if line.trim_end() == point => break Ok(()),
                Ok(Ok(line)) => seen.push(line),
                Ok(Err(e)) => break Err(format!("reading the child's output failed: {e}")),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    break Err(format!("the child did not reach {point:?} in time"));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(format!("the child exited without reaching {point:?}"));
                }
            }
        };
        // Blocked at the point or not, the child does not survive this call.
        let killed = child.kill();
        let status = child.wait()?;
        match verdict {
            Err(why) => Err(std::io::Error::other(format!(
                "{why} (child {status}; output: {seen:?})"
            ))),
            Ok(()) => {
                killed?;
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    if status.signal() != Some(9) {
                        return Err(std::io::Error::other(format!(
                            "the child was not killed by SIGKILL while blocked: {status}"
                        )));
                    }
                }
                record_kill_evidence(point)?;
                Ok(seen)
            }
        }
    }

    /// Starts a fresh child for `scenario`, waits for it to exit and returns the text of its last
    /// [`RESULT_PREFIX`] line. A non-zero exit, or no such line, is an error that carries the output.
    pub fn run(&self, scenario: &str) -> std::io::Result<String> {
        self.start(scenario)?.finish()
    }

    /// Starts a fresh child for `scenario` without waiting for it, so that several children run at once (the
    /// concurrent-publisher tests). [`Running::finish`] collects its answer.
    pub fn start(&self, scenario: &str) -> std::io::Result<Running> {
        let child = self
            .command(scenario)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        Ok(Running { child })
    }
}

/// Appends `kill=1 point=<point> digest=<build digest>` to `SP_SIM_EVIDENCE`, if set, so the phase gate can verify
/// that a `process-kill` test actually SIGKILLed a child under the evaluated build digest.
fn record_kill_evidence(point: &str) -> std::io::Result<()> {
    if let Some(path) = std::env::var_os("SP_SIM_EVIDENCE") {
        let digest = std::env::var("SP_BUILD_DIGEST")
            .ok()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "unbound".to_owned());
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(file, "kill=1 point={point} digest={digest}")?;
    }
    Ok(())
}

/// A child started by [`KillHarness::start`].
pub struct Running {
    child: Child,
}

impl Running {
    /// Waits for the child and returns the text of its last [`RESULT_PREFIX`] line; a non-zero exit, or no such
    /// line, is an error that carries the output.
    pub fn finish(self) -> std::io::Result<String> {
        let output = self.child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let answer = stdout
            .lines()
            .rev()
            .find_map(|line| line.strip_prefix(RESULT_PREFIX))
            .map(|text| text.trim_end().to_owned());
        match answer {
            Some(text) if output.status.success() => Ok(text),
            _ => Err(std::io::Error::other(format!(
                "the child exited with {} without a result: {} {}",
                output.status,
                stdout.trim_end(),
                stderr.trim_end()
            ))),
        }
    }
}
