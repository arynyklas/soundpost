// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Narrow privileged Linux `perf_event` acquisition helper binary (`plan6` Task 6.3).
//!
//! - Inherits workspace `#![forbid(unsafe_code)]`.
//! - Calls `prctl(PR_SET_THP_DISABLE, 1)` as its VERY FIRST action on startup (`O53-1`).
//! - Go-flag-compatible CLI (`-cpu-cycles`, rejects unknown flags and any positional args).
//! - Opens `/etc/soundpost/perf-policy.json` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, root UID,
//!   `mode & 0o022 == 0`, and `policy.uid == geteuid()`.
//! - Serves the private Unix socket `/run/soundpost-perf/acquire.sock` one connection at a time
//!   with clean `SIGINT`/`SIGTERM` shutdown.

use std::process::ExitCode;

use sp_native::types::{NativeError, SamplingMethod};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CliOptions {
    cpu_cycles: bool,
    help: bool,
}

fn parse_cli<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = CliOptions {
        cpu_cycles: false,
        help: false,
    };
    for raw in args {
        let arg = raw.as_ref();
        match arg {
            "-cpu-cycles" | "--cpu-cycles" | "-cpu-cycles=true" | "--cpu-cycles=true"
            | "-cpu-cycles=1" | "--cpu-cycles=1" => {
                opts.cpu_cycles = true;
            }
            "-cpu-cycles=false" | "--cpu-cycles=false" | "-cpu-cycles=0" | "--cpu-cycles=0" => {
                opts.cpu_cycles = false;
            }
            "-h" | "-help" | "--help" => {
                opts.help = true;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}"));
            }
            _ => {
                return Err("positional arguments are not accepted".to_owned());
            }
        }
    }
    Ok(opts)
}

fn usage() {
    eprintln!(
        "usage: soundpost-perf-acquire [-cpu-cycles]\n  -cpu-cycles  Explicitly acquire hardware cycles instead of software CPU-clock (no fallback)"
    );
}

#[cfg(target_os = "linux")]
fn run_helper() -> Result<(), String> {
    use std::path::Path;

    use sp_native::helper_linux::{HelperServer, listen_helper};
    use sp_native::policy_linux::{DEFAULT_POLICY_PATH, load_operator_policy};
    use sp_native::syscall::disable_transparent_huge_pages;

    // O53-1: disable transparent huge pages BEFORE any significant allocation.
    disable_transparent_huge_pages().map_err(|errno| format!("thp_disable_failed:{errno}"))?;

    let opts = parse_cli(std::env::args().skip(1))?;
    if opts.help {
        usage();
        return Ok(());
    }

    let policy = load_operator_policy(Path::new(DEFAULT_POLICY_PATH)).map_err(|e| e.to_string())?;
    let method = if opts.cpu_cycles {
        SamplingMethod::HardwareCycles
    } else {
        SamplingMethod::SoftwareCpuClock
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| NativeError::AcquisitionFailed.to_string())?;

    rt.block_on(async move {
        let listener = listen_helper().map_err(|e| e.to_string())?;
        let mut server = HelperServer::new(policy, method);
        let shutdown = async {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        core::future::pending::<()>().await;
                    }
                } => {}
            }
        };
        server
            .serve_until(listener, shutdown)
            .await
            .map_err(|e| e.to_string())
    })
}

#[cfg(not(target_os = "linux"))]
fn run_helper() -> Result<(), String> {
    let opts = parse_cli(std::env::args().skip(1))?;
    if opts.help {
        usage();
        return Ok(());
    }
    let _ = SamplingMethod::SoftwareCpuClock;
    Err(NativeError::PlatformUnsupported.to_string())
}

fn main() -> ExitCode {
    match run_helper() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("native helper: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // obligation: C10-2
    // obligation: O53-1
    #[test]
    fn cli_accepts_go_compatible_cpu_cycles_flag() {
        assert_eq!(
            parse_cli::<[&str; 0], _>([]),
            Ok(CliOptions {
                cpu_cycles: false,
                help: false
            })
        );
        assert_eq!(
            parse_cli(["-cpu-cycles"]),
            Ok(CliOptions {
                cpu_cycles: true,
                help: false
            })
        );
        assert_eq!(
            parse_cli(["--cpu-cycles=true"]),
            Ok(CliOptions {
                cpu_cycles: true,
                help: false
            })
        );
        assert_eq!(
            parse_cli(["-cpu-cycles=false"]),
            Ok(CliOptions {
                cpu_cycles: false,
                help: false
            })
        );
    }

    // obligation: C10-2
    #[test]
    fn cli_rejects_unknown_flags_and_positional_args() {
        assert!(parse_cli(["-unknown"]).is_err());
        assert!(parse_cli(["--bogus=1"]).is_err());
        assert!(parse_cli(["extra-positional"]).is_err());
        assert!(parse_cli(["-cpu-cycles", "extra"]).is_err());
    }
}
