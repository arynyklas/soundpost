// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Sandboxed Source Map v3 symbolicator subprocess binary (`C07-1`, `D9-5`, `O7-1`).
//!
//! Exact Go-flag-compatible CLI:
//! - `--worker-v1`
//! - `--probe-v1`
//! - `--stage-worker-v1`
//! - `--stage-probe-v1`
//!
//! Any other argument count or flag exits with code `64`.

#[cfg(target_os = "linux")]
mod sandbox_linux;
#[cfg(target_os = "linux")]
use sandbox_linux as sandbox;

#[cfg(not(target_os = "linux"))]
mod sandbox_other;
#[cfg(not(target_os = "linux"))]
use sandbox_other as sandbox;

use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use sp_artifacts::symbolicate::{
    DEFAULT_FRAME_TIMEOUT, DEFAULT_PROCESS_TIMEOUT, MAX_INPUT_BYTES, ProbeInput, ProbeResult,
    SymbolicateReason, WorkerInput, resolve_worker_batch,
};

fn usage_exit() -> ! {
    eprintln!(
        "usage: soundpost-symbolicate [--worker-v1 | --probe-v1 | --stage-worker-v1 | --stage-probe-v1]"
    );
    std::process::exit(64);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        usage_exit();
    }
    let code = match args[1].as_str() {
        "--worker-v1" => worker_main(),
        "--probe-v1" => probe_main(),
        "--stage-worker-v1" => stage_main(false),
        "--stage-probe-v1" => stage_main(true),
        _ => usage_exit(),
    };
    std::process::exit(code);
}

#[derive(Default)]
struct WatchdogState {
    started: bool,
    frame_deadline: Option<Instant>,
    done: bool,
}

struct Watchdog {
    inner: Arc<(Mutex<WatchdogState>, Condvar)>,
}

impl Watchdog {
    /// Spawns a single watchdog thread BEFORE `install_sandbox()` is called and waits until the
    /// thread is initialized and inside its wait loop, so zero thread-startup syscalls race with
    /// `SECCOMP_FILTER_FLAG_TSYNC`.
    fn spawn(process_timeout: Duration) -> Self {
        let inner = Arc::new((Mutex::new(WatchdogState::default()), Condvar::new()));
        let bg = Arc::clone(&inner);
        let process_deadline = Instant::now() + process_timeout;
        std::thread::spawn(move || {
            let (lock, cv) = &*bg;
            let mut st = lock.lock().expect("watchdog lock");
            st.started = true;
            cv.notify_all();
            loop {
                if st.done {
                    return;
                }
                let now = Instant::now();
                let next_deadline = match st.frame_deadline {
                    Some(fd) => fd.min(process_deadline),
                    None => process_deadline,
                };
                if now >= next_deadline {
                    std::process::exit(124);
                }
                let (guard, _) = cv
                    .wait_timeout(st, next_deadline - now)
                    .expect("watchdog wait");
                st = guard;
            }
        });
        {
            let (lock, cv) = &*inner;
            let mut st = lock.lock().expect("watchdog lock");
            while !st.started {
                st = cv.wait(st).expect("watchdog start wait");
            }
        }
        Self { inner }
    }

    fn arm_frame_timeout(&self, frame_timeout: Duration) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().expect("watchdog lock");
        if st.frame_deadline.is_none() {
            st.frame_deadline = Some(Instant::now() + frame_timeout);
            cv.notify_all();
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().expect("watchdog lock");
        st.done = true;
        cv.notify_all();
    }
}

fn executable_hash() -> io::Result<[u8; 32]> {
    let exe = std::env::current_exe()?;
    let mut file = std::fs::File::open(exe)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn read_bounded_stdin(max: usize, on_first_byte: impl FnOnce()) -> Result<Vec<u8>, ()> {
    let mut stdin = io::stdin().lock();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut armed = false;
    let mut on_first = Some(on_first_byte);
    loop {
        let n = stdin.read(&mut buf).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        if !armed {
            armed = true;
            if let Some(cb) = on_first.take() {
                cb();
            }
        }
        if out.len().saturating_add(n) > max {
            return Err(());
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn worker_main() -> i32 {
    let Ok(digest) = executable_hash() else {
        return 70;
    };
    let watchdog = Watchdog::spawn(DEFAULT_PROCESS_TIMEOUT);

    let mut ack = [0u8; 1];
    if io::stdin().read_exact(&mut ack).is_err() || ack[0] != b'A' {
        return 70;
    }
    if sandbox::install_sandbox().is_err() {
        let _ = io::stdout().write_all(b"U");
        let _ = io::stdout().flush();
        return 71;
    }
    let mut ready = [0u8; 33];
    ready[0] = b'R';
    ready[1..].copy_from_slice(&digest);
    if io::stdout().write_all(&ready).is_err() || io::stdout().flush().is_err() {
        return 70;
    }

    let Ok(raw) = read_bounded_stdin(MAX_INPUT_BYTES, || {
        watchdog.arm_frame_timeout(DEFAULT_FRAME_TIMEOUT);
    }) else {
        return 72;
    };
    if sp_model::validate(&raw).is_err() {
        return 72;
    }
    let Ok(input) = serde_json::from_slice::<WorkerInput>(&raw) else {
        return 72;
    };
    let out = resolve_worker_batch(&input);
    let Ok(encoded) = serde_json::to_vec(&out) else {
        return 70;
    };
    if io::stdout().write_all(&encoded).is_err() || io::stdout().flush().is_err() {
        return 70;
    }
    0
}

fn probe_main() -> i32 {
    let Ok(digest) = executable_hash() else {
        return 70;
    };
    let _watchdog = Watchdog::spawn(DEFAULT_PROCESS_TIMEOUT);

    let mut ack = [0u8; 1];
    if io::stdin().read_exact(&mut ack).is_err() || ack[0] != b'A' {
        return 70;
    }
    if sandbox::install_sandbox().is_err() {
        let _ = io::stdout().write_all(b"U");
        let _ = io::stdout().flush();
        return 71;
    }
    let mut ready = [0u8; 33];
    ready[0] = b'R';
    ready[1..].copy_from_slice(&digest);
    if io::stdout().write_all(&ready).is_err() || io::stdout().flush().is_err() {
        return 70;
    }

    let Ok(raw) = read_bounded_stdin(1024, || {}) else {
        return 72;
    };
    if sp_model::validate(&raw).is_err() {
        return 72;
    }
    let Ok(input) = serde_json::from_slice::<ProbeInput>(&raw) else {
        return 72;
    };
    let denied = sandbox::probe_operation(input.kind);
    let res = ProbeResult {
        kind: input.kind,
        reason: if denied {
            SymbolicateReason::Resolved
        } else {
            SymbolicateReason::WorkerFailure
        },
        denied,
        oom_killed: false,
        exit_code: 0,
    };
    let Ok(encoded) = serde_json::to_vec(&res) else {
        return 70;
    };
    if io::stdout().write_all(&encoded).is_err() || io::stdout().flush().is_err() {
        return 70;
    }
    0
}

fn stage_main(probe: bool) -> i32 {
    let _watchdog = Watchdog::spawn(DEFAULT_PROCESS_TIMEOUT);
    sandbox::stage_exec(probe)
}
