// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost standalone node agent binary (`plan6` Task 6.4).
//!
//! - Inherits workspace `#![forbid(unsafe_code)]`.
//! - Go-flag-compatible CLI: `-config <json>`, `-once`, `-validate`.
//! - Exit codes: `2` on flag/config error, `1` on runtime/collection error, `0` on success.
//! - Accepts ZERO remote commands and reads ZERO process command lines or environments.

use std::path::Path;
use std::process::ExitCode;

use sp_native::agent::{Agent, AgentConfig};

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliOptions {
    config: Option<String>,
    once: bool,
    validate: bool,
    help: bool,
}

fn parse_cli<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = CliOptions {
        config: None,
        once: false,
        validate: false,
        help: false,
    };
    let mut iter = args.into_iter();
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "-config" | "--config" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "flag needs an argument: -config".to_owned())?;
                opts.config = Some(val.as_ref().to_owned());
            }
            "-once" | "--once" | "-once=true" | "--once=true" | "-once=1" | "--once=1" => {
                opts.once = true;
            }
            "-once=false" | "--once=false" | "-once=0" | "--once=0" => {
                opts.once = false;
            }
            "-validate" | "--validate" | "-validate=true" | "--validate=true" | "-validate=1"
            | "--validate=1" => {
                opts.validate = true;
            }
            "-validate=false" | "--validate=false" | "-validate=0" | "--validate=0" => {
                opts.validate = false;
            }
            "-h" | "-help" | "--help" => {
                opts.help = true;
            }
            other => {
                if let Some(val) = other
                    .strip_prefix("-config=")
                    .or_else(|| other.strip_prefix("--config="))
                {
                    opts.config = Some(val.to_owned());
                } else if other.starts_with('-') {
                    return Err(format!("unknown flag: {other}"));
                } else {
                    return Err(format!("unexpected positional argument: {other}"));
                }
            }
        }
    }
    Ok(opts)
}

fn usage() {
    eprintln!(
        "usage: soundpost-agent -config <path> [-once] [-validate]\n  -config <path>  path of the agent configuration file (JSON)\n  -once           run one collection cycle and exit non-zero if any component failed\n  -validate       validate the configuration and exit"
    );
}

fn run(args: &[String]) -> u8 {
    let opts = match parse_cli(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("soundpost-agent: {e}");
            return 2;
        }
    };
    if opts.help {
        usage();
        return 0;
    }
    let Some(config_path) = opts.config.filter(|p| !p.is_empty()) else {
        eprintln!("soundpost-agent: -config is required");
        return 2;
    };
    let cfg = match AgentConfig::load(Path::new(&config_path)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if opts.validate {
        return 0;
    }
    let mut agent = match Agent::from_config(cfg) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => return 1,
    };
    if opts.once {
        let rep = rt.block_on(agent.cycle());
        return if rep.failed { 1 } else { 0 };
    }
    let res = rt.block_on(async move {
        let shutdown = async {
            #[cfg(unix)]
            {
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
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        };
        agent.run_until(shutdown).await
    });
    match res {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sp-agent-cli-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // obligation: O6-5
    // obligation: D10.3-1
    // obligation: R09-1
    #[test]
    fn cli_flag_parsing_and_exit_codes() {
        assert_eq!(run(&[]), 2);
        assert_eq!(run(&["-unknown".to_owned()]), 2);
        assert_eq!(run(&["-config".to_owned()]), 2);
        assert_eq!(run(&["positional".to_owned()]), 2);

        let parsed = parse_cli(["-config=/etc/a.json", "-once", "-validate"]).unwrap();
        assert_eq!(parsed.config.as_deref(), Some("/etc/a.json"));
        assert!(parsed.once);
        assert!(parsed.validate);
    }

    // obligation: O6-5
    #[test]
    fn validate_flag_exits_0_for_valid_config_and_2_for_invalid() {
        let dir = unique_tmp_dir("validate");
        let cred = dir.join("cred.tok");
        let state = dir.join("state");
        fs::write(&cred, "secret-token\n").unwrap();
        let cfg_path = dir.join("agent.json");
        let valid_json = serde_json::json!({
            "version": 1,
            "server": "https://ingest.example.test:8443",
            "credential_file": cred.to_str().unwrap(),
            "state_dir": state.to_str().unwrap(),
            "org": "00000000000000000000000000000001",
            "project": "00000000000000000000000000000002",
            "source": "00000000000000000000000000000003",
            "policy_revision": 1,
            "resource": {
                "service_id": "00000000000000000000000000000004",
                "environment_id": "00000000000000000000000000000005",
                "build_id": "00000000000000000000000000000006",
                "instance_pseudonym": "node-alpha"
            },
            "host": {
                "interval": "30s",
                "allow": ["cpu", "memory", "load"]
            },
            "browser_profiling": {
                "enabled": false
            }
        });
        fs::write(&cfg_path, serde_json::to_vec(&valid_json).unwrap()).unwrap();
        assert_eq!(
            run(&[
                "-config".to_owned(),
                cfg_path.to_str().unwrap().to_owned(),
                "-validate".to_owned()
            ]),
            0
        );

        let bad_path = dir.join("bad.json");
        fs::write(&bad_path, b"{\"version\": 99}").unwrap();
        assert_eq!(
            run(&[
                "-config".to_owned(),
                bad_path.to_str().unwrap().to_owned(),
                "-validate".to_owned()
            ]),
            2
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
