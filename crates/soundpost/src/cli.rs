// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned Go-flag-compatible CLI parser and subcommand implementations for `soundpost` (`plan3` Task 3.8).
//!
//! Supports `-flag`, `--flag`, `--flag=value`, `-flag=value`, `--flag value`, boolean flags, and
//! Go-style durations (`500ms`, `5s`, `1m30s`).
//!
//! Subcommands:
//! - `soundpost serve ...`
//! - `soundpost cluster-seed --out PATH`
//! - `soundpost version [--json]`
//! - `soundpost ready [--json] [--url URL] [--ca-cert PEM | --data-dir DIR] [--timeout 5s]`
//! - `soundpost membership <status|add-learner|replace> --data-dir DIR ...`
//! - `soundpost config <validate|render|check> ...`

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use sp_app::{
    AppConfig, AppCore, AppError, AppMode, BOOTSTRAP_TOKEN_FILE, EarlyHttpsListener,
    MembershipSocketServer, MembershipStepRequest, ensure_local_tls, prepare_private_dir,
    probe_https_readyz, query_membership_status, send_membership_step, write_cluster_seed,
    write_private_file,
};
use sp_auth::config::{InstallConfig, NodeConfig};
use sp_auth::oidc::TrustedProxySelector;
use sp_control::store::CONTROL_FORMAT_VERSION;
use sp_httpapi::backends::ReadyzReport;
use sp_model::ROUTE_SLOTS;
use sp_replica::net::PEER_WIRE_VERSION_V1;
use sp_storage::watchdog::WatchdogConfig;

/// Current binary version string.
pub const VERSION: &str = "0.0.0-dev";
/// Supported production server platforms.
pub const SUPPORTED_PLATFORMS: [&str; 2] = ["linux/amd64", "linux/arm64"];

/// Safe CLI failure that maps to a bounded single-line stderr message without leaking secrets.
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    NotReady,
    App(AppError),
    Config(String),
    Membership(String),
    Io(String),
}

impl CliError {
    /// Returns a safe single-line operator error message (never leaks secrets or raw tokens).
    pub fn safe_line(&self, subcommand: Option<&str>) -> String {
        match self {
            CliError::Usage(msg) => format!("soundpost: {msg}"),
            CliError::NotReady => "soundpost: not ready".to_owned(),
            CliError::Config(msg) => format!("soundpost config: {msg}"),
            CliError::Membership(msg) => format!("soundpost membership: {msg}"),
            CliError::App(AppError::InsecureMode) => {
                "soundpost: the data directory or TLS private key is accessible to other users; it must be mode 0700 and the key 0600".to_owned()
            }
            CliError::App(AppError::LegacyVolumeLayout) => {
                "soundpost: legacy data volume layout detected; migrate or start with a fresh private directory".to_owned()
            }
            CliError::App(e) => {
                if subcommand == Some("serve") {
                    format!("soundpost: startup or service failed (reason={})", e.reason_code())
                } else {
                    format!("soundpost: {}", e.safe_operator_line())
                }
            }
            CliError::Io(msg) => {
                let first = msg.lines().next().unwrap_or("io_error");
                format!("soundpost: {first}")
            }
        }
    }
}

/// Owned Go-style flag set (`-flag`, `--flag`, `--flag=val`, `--flag val`).
pub struct FlagParser {
    bool_flags: BTreeSet<&'static str>,
    value_flags: BTreeSet<&'static str>,
    values: BTreeMap<String, String>,
    bools: BTreeMap<String, bool>,
    positionals: Vec<String>,
}

impl FlagParser {
    pub fn new(bool_flags: &[&'static str], value_flags: &[&'static str]) -> Self {
        Self {
            bool_flags: bool_flags.iter().copied().collect(),
            value_flags: value_flags.iter().copied().collect(),
            values: BTreeMap::new(),
            bools: BTreeMap::new(),
            positionals: Vec::new(),
        }
    }

    pub fn parse(&mut self, args: &[String]) -> Result<(), CliError> {
        let mut i = 0usize;
        let mut stop_flags = false;
        while i < args.len() {
            let arg = &args[i];
            if stop_flags || !arg.starts_with('-') || arg == "-" {
                self.positionals.push(arg.clone());
                i += 1;
                continue;
            }
            if arg == "--" {
                stop_flags = true;
                i += 1;
                continue;
            }
            let stripped = arg.strip_prefix("--").unwrap_or(&arg[1..]);
            let (name, inline_val) = match stripped.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (stripped, None),
            };
            if self.bool_flags.contains(name) {
                let val = match inline_val {
                    None => true,
                    Some(v) => parse_go_bool(v).ok_or_else(|| {
                        CliError::Usage(format!("invalid boolean value for flag --{name}"))
                    })?,
                };
                self.bools.insert(name.to_owned(), val);
                i += 1;
            } else if self.value_flags.contains(name) {
                let val = match inline_val {
                    Some(v) => v.to_owned(),
                    None => {
                        i += 1;
                        args.get(i).cloned().ok_or_else(|| {
                            CliError::Usage(format!("flag --{name} requires a value"))
                        })?
                    }
                };
                self.values.insert(name.to_owned(), val);
                i += 1;
            } else {
                return Err(CliError::Usage(format!("unknown flag --{name}")));
            }
        }
        Ok(())
    }

    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn get_bool(&self, name: &str) -> bool {
        self.bools.get(name).copied().unwrap_or(false)
    }

    pub fn get_u64(&self, name: &str) -> Result<Option<u64>, CliError> {
        match self.get_str(name) {
            None => Ok(None),
            Some(v) => v
                .parse::<u64>()
                .map(Some)
                .map_err(|_| CliError::Usage(format!("invalid integer for --{name}"))),
        }
    }

    pub fn positionals(&self) -> &[String] {
        &self.positionals
    }
}

fn parse_go_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Parses Go-style duration strings (`"5s"`, `"250ms"`, `"1m30s"`, `"0"`).
pub fn parse_go_duration(raw: &str) -> Result<Duration, CliError> {
    let s = raw.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.is_empty() || s.starts_with('-') {
        return Err(CliError::Usage(format!("invalid duration: {raw}")));
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(CliError::Usage(format!("invalid duration: {raw}")));
        }
        let num: u128 = s[num_start..i]
            .parse()
            .map_err(|_| CliError::Usage(format!("invalid duration: {raw}")))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult: u128 = match unit {
            "ns" => 1,
            "us" | "µs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            _ => return Err(CliError::Usage(format!("unknown duration unit in {raw}"))),
        };
        total_ns = total_ns
            .checked_add(
                num.checked_mul(mult)
                    .ok_or_else(|| CliError::Usage(format!("duration overflow: {raw}")))?,
            )
            .ok_or_else(|| CliError::Usage(format!("duration overflow: {raw}")))?;
    }
    let secs = u64::try_from(total_ns / 1_000_000_000)
        .map_err(|_| CliError::Usage(format!("duration overflow: {raw}")))?;
    let nanos = (total_ns % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

/// Top-level async CLI dispatcher (takes `args` excluding `argv[0]`).
pub async fn dispatch(
    args: &[String],
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> Result<(), CliError> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "usage: soundpost <serve|cluster-seed|version|ready|membership|config|backup> [flags]"
                .to_owned(),
        ));
    };
    let rest = &args[1..];
    match cmd {
        "version" => run_version(rest, out),
        "cluster-seed" => run_cluster_seed(rest, out),
        "ready" => run_ready(rest, out).await,
        "membership" => run_membership(rest, out).await,
        "config" => run_config(rest, out),
        "backup" => run_backup(rest, out),
        "serve" => run_serve(rest, err_out).await,
        _ => Err(CliError::Usage(
            "usage: soundpost <serve|cluster-seed|version|ready|membership|config|backup> [flags]"
                .to_owned(),
        )),
    }
}

/// `soundpost version [--json]`
pub fn run_version(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let mut fp = FlagParser::new(&["json"], &[]);
    fp.parse(args)?;
    if !fp.positionals().is_empty() {
        return Err(CliError::Usage(
            "usage: soundpost version [--json]".to_owned(),
        ));
    }
    let platform = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let info = serde_json::json!({
        "version": VERSION,
        "commit": option_env!("SOUNDPOST_GIT_COMMIT").unwrap_or("unknown"),
        "build_id": option_env!("SOUNDPOST_BUILD_ID").unwrap_or("unknown"),
        "platform": platform,
        "supported_platforms": SUPPORTED_PLATFORMS,
        "ui_embedded": true,
        "route_slots": ROUTE_SLOTS,
        "peer_wire_version": PEER_WIRE_VERSION_V1,
        "control_format_version": CONTROL_FORMAT_VERSION,
    });
    if fp.get_bool("json") {
        let mut s = serde_json::to_string(&info).map_err(|e| CliError::Io(e.to_string()))?;
        s.push('\n');
        out.write_all(s.as_bytes())
            .map_err(|e| CliError::Io(e.to_string()))?;
    } else {
        writeln!(
            out,
            "soundpost {} (commit {}, build {}, {})",
            VERSION,
            option_env!("SOUNDPOST_GIT_COMMIT").unwrap_or("unknown"),
            option_env!("SOUNDPOST_BUILD_ID").unwrap_or("unknown"),
            platform
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

/// `soundpost cluster-seed --out PATH`
pub fn run_cluster_seed(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let mut fp = FlagParser::new(&["json"], &["out"]);
    fp.parse(args)?;
    let Some(out_path) = fp.get_str("out") else {
        return Err(CliError::Usage(
            "usage: soundpost cluster-seed --out PATH [--json]".to_owned(),
        ));
    };
    if out_path.is_empty() || !fp.positionals().is_empty() {
        return Err(CliError::Usage(
            "usage: soundpost cluster-seed --out PATH [--json]".to_owned(),
        ));
    }
    let seed = write_cluster_seed(Path::new(out_path)).map_err(CliError::App)?;
    if fp.get_bool("json") {
        let line = serde_json::json!({
            "cluster_id": seed.cluster_id,
            "control_group": seed.control_group,
            "format_version": seed.format_version,
        })
        .to_string();
        writeln!(out, "{line}").map_err(|e| CliError::Io(e.to_string()))?;
    } else {
        writeln!(
            out,
            "cluster seed written (cluster_id={}, mode 0600)",
            seed.cluster_id
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

/// `soundpost ready [--json] [--url URL] [--ca-cert PEM | --data-dir DIR] [--timeout 5s]`
pub async fn run_ready(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let mut fp = FlagParser::new(&["json"], &["url", "ca-cert", "data-dir", "timeout"]);
    fp.parse(args)?;
    if !fp.positionals().is_empty() {
        return Err(CliError::Usage(
            "usage: soundpost ready [--json] [--url https://HOST:PORT] [--ca-cert PEM | --data-dir DIR] [--timeout 5s]".to_owned(),
        ));
    }
    let url = fp.get_str("url").unwrap_or("https://127.0.0.1:8443");
    let ca_flag = fp.get_str("ca-cert");
    let dir_flag = fp.get_str("data-dir");
    if ca_flag.is_some() && dir_flag.is_some() {
        return Err(CliError::Usage(
            "pass at most one of --ca-cert or --data-dir".to_owned(),
        ));
    }
    let timeout = match fp.get_str("timeout") {
        Some(raw) => parse_go_duration(raw)?,
        None => Duration::from_secs(5),
    };
    if timeout.is_zero() || timeout > Duration::from_secs(60) {
        return Err(CliError::Usage("timeout must be in (0s, 60s]".to_owned()));
    }
    let ca_path: Option<PathBuf> = if let Some(c) = ca_flag {
        Some(PathBuf::from(c))
    } else {
        dir_flag.map(|d| Path::new(d).join("server.crt"))
    };

    let report: ReadyzReport = probe_ready_url(url, ca_path.as_deref(), timeout).await;
    if fp.get_bool("json") {
        let json = serde_json::to_string(&report).map_err(|e| CliError::Io(e.to_string()))?;
        writeln!(out, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
    } else if report.ready {
        writeln!(
            out,
            "ready version={} applied_cursor={}",
            report.version.as_deref().unwrap_or("unknown"),
            report.applied_cursor.as_deref().unwrap_or("0")
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    } else {
        writeln!(
            out,
            "not ready: {}",
            report.reason.as_deref().unwrap_or("unavailable")
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    if report.ready {
        Ok(())
    } else {
        Err(CliError::NotReady)
    }
}

async fn probe_ready_url(url: &str, ca_path: Option<&Path>, timeout: Duration) -> ReadyzReport {
    let ca_pem = if let Some(ca) = ca_path {
        let Ok(bytes) = std::fs::read(ca) else {
            return ReadyzReport::unready("unreachable", Vec::new());
        };
        bytes
    } else if let Some(bytes) = load_default_ca_bundle() {
        bytes
    } else {
        return ReadyzReport::unready("unreachable", Vec::new());
    };
    probe_https_readyz(url, &ca_pem, timeout).await
}

fn load_default_ca_bundle() -> Option<Vec<u8>> {
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty()
            && let Ok(bytes) = std::fs::read(trimmed)
        {
            return Some(bytes);
        }
    }
    for candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(bytes) = std::fs::read(candidate) {
            return Some(bytes);
        }
    }
    None
}

/// `soundpost membership <status|add-learner|replace> --data-dir DIR ...`
pub async fn run_membership(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let Some(op) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "usage: soundpost membership status|add-learner|replace --data-dir DIR".to_owned(),
        ));
    };
    let mut fp = FlagParser::new(
        &["json"],
        &[
            "data-dir",
            "slot",
            "id",
            "address",
            "identity",
            "failure-domain",
            "incarnation",
            "remove",
            "promote",
        ],
    );
    fp.parse(&args[1..])?;
    let Some(dir) = fp.get_str("data-dir") else {
        return Err(CliError::Usage(
            "usage: soundpost membership status|add-learner|replace --data-dir DIR".to_owned(),
        ));
    };
    let data_dir = Path::new(dir);
    match op {
        "status" => {
            let report = query_membership_status(data_dir)
                .await
                .map_err(|e| CliError::Membership(e.safe_operator_line()))?;
            let json =
                serde_json::to_string_pretty(&report).map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(out, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        "add-learner" => {
            let id = fp
                .get_u64("id")?
                .ok_or_else(|| CliError::Usage("add-learner requires --id".to_owned()))?;
            let slot = fp.get_u64("slot")?.map(|v| v as u8);
            let incarnation = fp.get_u64("incarnation")?;
            let peer_address = fp
                .get_str("address")
                .map(|s| s.strip_prefix("https://").unwrap_or(s).to_owned());
            let req = MembershipStepRequest {
                action: "add-learner".to_owned(),
                slot,
                learner_id: Some(id),
                old_voter: None,
                peer_address,
                incarnation,
                node_of: BTreeMap::new(),
            };
            let outcome = send_membership_step(data_dir, &req)
                .await
                .map_err(|e| CliError::Membership(e.safe_operator_line()))?;
            let json = serde_json::to_string(&outcome).map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(out, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        "replace" => {
            let remove = fp
                .get_u64("remove")?
                .ok_or_else(|| CliError::Usage("replace requires --remove".to_owned()))?;
            let promote = fp
                .get_u64("promote")?
                .ok_or_else(|| CliError::Usage("replace requires --promote".to_owned()))?;
            let slot = fp.get_u64("slot")?.map(|v| v as u8);
            let req = MembershipStepRequest {
                action: "replace".to_owned(),
                slot,
                learner_id: Some(promote),
                old_voter: Some(remove),
                peer_address: None,
                incarnation: None,
                node_of: BTreeMap::new(),
            };
            let outcome = send_membership_step(data_dir, &req)
                .await
                .map_err(|e| CliError::Membership(e.safe_operator_line()))?;
            let json = serde_json::to_string(&outcome).map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(out, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        _ => Err(CliError::Usage(
            "usage: soundpost membership status|add-learner|replace --data-dir DIR".to_owned(),
        )),
    }
}

/// `soundpost config <validate|render|check> --file PATH [--out-dir DIR] [--json]` (`O111-1`)
pub fn run_config(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "usage: soundpost config <validate|render|check> --file PATH [--out-dir DIR] [--json]"
                .to_owned(),
        ));
    };
    let mut fp = FlagParser::new(&["json"], &["file", "config", "out-dir"]);
    fp.parse(&args[1..])?;
    let path_str = fp
        .get_str("file")
        .or_else(|| fp.get_str("config"))
        .or_else(|| fp.positionals().first().map(String::as_str))
        .ok_or_else(|| {
            CliError::Usage(
                "usage: soundpost config <validate|render|check> --file PATH [--out-dir DIR]"
                    .to_owned(),
            )
        })?;

    let raw = std::fs::read_to_string(path_str)
        .map_err(|e| CliError::Config(format!("unable to read config file: {e}")))?;
    let cfg = InstallConfig::parse_yaml(&raw).map_err(|e| CliError::Config(e.to_string()))?;
    cfg.validate()
        .map_err(|e| CliError::Config(e.to_string()))?;

    match sub {
        "validate" => {
            if fp.get_bool("json") {
                let json = serde_json::json!({
                    "valid": true,
                    "summary": cfg.summary(),
                });
                writeln!(out, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
            } else {
                writeln!(out, "valid: {}", cfg.summary())
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
            Ok(())
        }
        "render" => {
            let rendered = cfg
                .render_node_configs()
                .map_err(|e| CliError::Config(e.to_string()))?;
            if let Some(out_dir) = fp.get_str("out-dir") {
                let dir = Path::new(out_dir);
                std::fs::create_dir_all(dir)
                    .map_err(|e| CliError::Io(format!("create out-dir: {e}")))?;
                let mut written = Vec::new();
                for (id, json_str) in &rendered {
                    let target = dir.join(format!("node-{id}.json"));
                    write_private_file(&target, json_str.as_bytes(), 0o600)
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    written.push(target.display().to_string());
                }
                if fp.get_bool("json") {
                    let obj = serde_json::json!({ "rendered": written });
                    writeln!(out, "{obj}").map_err(|e| CliError::Io(e.to_string()))?;
                } else {
                    for w in written {
                        writeln!(out, "wrote {w}").map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
            } else if fp.get_bool("json") {
                let mut map = serde_json::Map::new();
                for (id, json_str) in rendered {
                    let v: serde_json::Value = serde_json::from_str(&json_str)
                        .map_err(|e| CliError::Config(e.to_string()))?;
                    map.insert(id.to_string(), v);
                }
                let txt = serde_json::to_string_pretty(&serde_json::Value::Object(map))
                    .map_err(|e| CliError::Io(e.to_string()))?;
                writeln!(out, "{txt}").map_err(|e| CliError::Io(e.to_string()))?;
            } else {
                for (id, json_str) in rendered {
                    writeln!(out, "# node-{id}.json\n{json_str}")
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
            Ok(())
        }
        "check" => {
            let mut missing = Vec::new();
            for n in &cfg.nodes {
                if !n.certificate.is_empty() && !Path::new(&n.certificate).is_file() {
                    missing.push(format!("node.{}.certificate", n.id));
                }
                if let Some(p) = n.private_key.file_path()
                    && !Path::new(p).is_file()
                {
                    missing.push(format!("node.{}.private_key", n.id));
                }
            }
            if !cfg.cluster.ca.is_empty() && !Path::new(&cfg.cluster.ca).is_file() {
                missing.push("cluster.ca".to_owned());
            }
            if let Some(p) = cfg.cluster.seed.file_path()
                && !Path::new(p).is_file()
            {
                missing.push("cluster.seed".to_owned());
            }
            if fp.get_bool("json") {
                let obj = serde_json::json!({
                    "valid": true,
                    "ready": missing.is_empty(),
                    "missing": missing,
                    "summary": cfg.summary(),
                });
                writeln!(out, "{obj}").map_err(|e| CliError::Io(e.to_string()))?;
            } else if missing.is_empty() {
                writeln!(out, "check ok: {}", cfg.summary())
                    .map_err(|e| CliError::Io(e.to_string()))?;
            } else {
                writeln!(out, "check missing: {}", missing.join(", "))
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
            if missing.is_empty() {
                Ok(())
            } else {
                Err(CliError::Config(
                    "referenced local files are missing".to_owned(),
                ))
            }
        }
        _ => Err(CliError::Usage(
            "usage: soundpost config <validate|render|check> --file PATH [--out-dir DIR]"
                .to_owned(),
        )),
    }
}

/// `soundpost serve ...`
pub async fn run_serve(args: &[String], err_out: &mut dyn Write) -> Result<(), CliError> {
    let mut fp = FlagParser::new(
        &["acknowledge-uncertain", "notify-smtp-require-auth"],
        &[
            "mode",
            "data-dir",
            "listen",
            "tls-cert",
            "tls-key",
            "oidc-config",
            "web-dir",
            "cluster-config",
            "node-id",
            "startup-hold-file",
            "trusted-proxy",
            // Auxiliary worker / symbolicator / scrape / authority flags:
            "symbolicate-bin",
            "symbolicate-sandbox",
            "symbolicate-config",
            "symbolicate-cgroup-root",
            "scrape-config",
            "authority-dir",
            "authority-s3-endpoint",
            "authority-s3-region",
            "authority-s3-bucket",
            "authority-s3-prefix",
            "authority-keys",
            "authority-restricted-keys",
            "authority-installation",
            "worker-interval",
            "public-origin",
            "notify-egress-allow",
            "notify-ca-file",
            "notify-telegram-api",
            "notify-send-timeout",
            "notify-smtp-host",
            "notify-smtp-port",
            "notify-smtp-tls",
            "notify-smtp-user",
            "notify-smtp-from",
            "notify-smtp-server-name",
            "recording-source-credential-file",
        ],
    );
    fp.parse(args)?;
    if !fp.positionals().is_empty() {
        return Err(CliError::Usage(
            "usage: soundpost serve --mode=single --data-dir PATH --listen ADDRESS [--tls-cert PATH --tls-key PATH]".to_owned(),
        ));
    }

    let mode_str = fp.get_str("mode").unwrap_or("single");
    let mode = match mode_str {
        "single" => AppMode::Single,
        "distributed" => AppMode::Distributed,
        _ => {
            return Err(CliError::Usage(
                "valid --mode (single or distributed) required".to_owned(),
            ));
        }
    };
    let Some(data_dir_str) = fp.get_str("data-dir").filter(|s| !s.is_empty()) else {
        return Err(CliError::Usage("--data-dir PATH is required".to_owned()));
    };
    let data_dir = PathBuf::from(data_dir_str);
    let listen_str = fp.get_str("listen").unwrap_or("127.0.0.1:8443");
    let _listen_addr: SocketAddr = listen_str
        .parse()
        .map_err(|_| CliError::Usage("invalid --listen socket address".to_owned()))?;
    let tls_cert = fp.get_str("tls-cert").filter(|s| !s.is_empty());
    let tls_key = fp.get_str("tls-key").filter(|s| !s.is_empty());
    if tls_cert.is_some() != tls_key.is_some() {
        return Err(CliError::Usage(
            "--tls-cert and --tls-key must be supplied together".to_owned(),
        ));
    }

    let trusted_proxies = parse_trusted_proxies(fp.get_str("trusted-proxy").unwrap_or(""))?;
    let hold_path = fp
        .get_str("startup-hold-file")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let oidc_config_path = fp
        .get_str("oidc-config")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let web_dir = fp
        .get_str("web-dir")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let cluster_config = match fp.get_str("cluster-config").filter(|s| !s.is_empty()) {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| CliError::Config(format!("read cluster-config: {e}")))?;
            let nc: NodeConfig = serde_json::from_str(&raw)
                .map_err(|e| CliError::Config(format!("parse cluster-config: {e}")))?;
            Some(nc)
        }
        None => None,
    };
    if mode == AppMode::Distributed && cluster_config.is_none() {
        return Err(CliError::Usage(
            "--cluster-config is required when --mode=distributed".to_owned(),
        ));
    }
    let node_id_override = fp.get_u64("node-id")?;

    // 1. Refuse legacy layout and enforce 0700 data-dir & 0600 private key permissions.
    prepare_private_dir(&data_dir, tls_key.map(Path::new)).map_err(CliError::App)?;

    // 2. Resolve or generate local self-signed TLS certificate & key.
    let (cert_path, key_path) = match (tls_cert, tls_key) {
        (Some(c), Some(k)) => (PathBuf::from(c), PathBuf::from(k)),
        _ => {
            let (c, k, generated) =
                ensure_local_tls(&data_dir, listen_str).map_err(CliError::App)?;
            if generated {
                let _ = writeln!(
                    err_out,
                    "Trust the generated server.crt through an authenticated channel before connecting."
                );
            }
            (c, k)
        }
    };

    // 3. Start early HTTPS 1.3 listener BEFORE opening storage (`503 startup_hold` or `starting`).
    let initial_reason = if hold_path.as_ref().is_some_and(|p| !p.exists()) {
        "startup_hold"
    } else {
        "starting"
    };
    let early = EarlyHttpsListener::start(listen_str, &cert_path, &key_path, initial_reason)
        .await
        .map_err(CliError::App)?;

    // 4. If --startup-hold-file is set and absent, wait until it appears or shutdown signal arrives.
    if let Some(ref hold) = hold_path {
        let mut interval = tokio::time::interval(Duration::from_millis(100));
        while !hold.exists() {
            tokio::select! {
                    _ = shutdown_signal() => {
                let _ = early.shutdown().await;
                return Ok(());
            }
            _ = interval.tick() => {}
                }
        }
        early.set_reason("starting");
    }

    // 5. Build AppConfig and open real durable storage/control/Raft core.
    let mut cfg = match (mode, cluster_config) {
        (AppMode::Single, _) => AppConfig::single(&data_dir),
        (AppMode::Distributed, Some(nc)) => AppConfig::distributed(&data_dir, nc),
        (AppMode::Distributed, None) => unreachable!("checked above"),
    };
    if let Some(nid) = node_id_override.filter(|&n| n > 0) {
        cfg.node_id = nid;
    }
    cfg.oidc_config_path = oidc_config_path;
    cfg.trusted_proxies = trusted_proxies;
    cfg.web_dir = web_dir;
    cfg.version = VERSION.to_owned();
    cfg.watchdog = WatchdogConfig::default();
    cfg.acknowledge_uncertain = fp.get_bool("acknowledge-uncertain");
    cfg.symbolicate_bin = fp
        .get_str("symbolicate-bin")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    cfg.symbolicate_cgroup_root = fp
        .get_str("symbolicate-cgroup-root")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(wi) = fp.get_str("worker-interval").filter(|s| !s.is_empty()) {
        cfg.worker_interval = parse_go_duration(wi)?;
    }
    if let Some(allow) = fp.get_str("notify-egress-allow").filter(|s| !s.is_empty()) {
        cfg.notify_egress_allow = allow
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    cfg.notify_ca_file = fp
        .get_str("notify-ca-file")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(tmo) = fp.get_str("notify-send-timeout").filter(|s| !s.is_empty()) {
        cfg.notify_send_timeout = parse_go_duration(tmo)?;
    }

    let core_res = AppCore::open_host(cfg).await;
    let core = match core_res {
        Ok(c) => c,
        Err(AppError::SchemaNewer { .. }) => {
            early.set_reason("schema_newer");
            shutdown_signal().await;
            let _ = early.shutdown().await;
            return Ok(());
        }
        Err(AppError::SchemaOld { .. }) => {
            early.set_reason("schema_old");
            shutdown_signal().await;
            let _ = early.shutdown().await;
            return Ok(());
        }
        Err(e) => {
            let _ = early.shutdown().await;
            return Err(CliError::App(e));
        }
    };

    // 6. Emit path-only bootstrap.token notice (NEVER print the token itself!).
    if core.has_bootstrap_token_file.load(Ordering::Acquire) {
        let _ = writeln!(
            err_out,
            "A one-time bootstrap token is in {} (mode 0600); it is not printed.",
            data_dir.join(BOOTSTRAP_TOKEN_FILE).display()
        );
    }

    // 7. Start local-only Unix membership.sock in distributed mode.
    let membership_srv = if mode == AppMode::Distributed {
        match MembershipSocketServer::start(core.clone()) {
            Ok(srv) => Some(srv),
            Err(e) => {
                let _ = writeln!(
                    err_out,
                    "membership socket unavailable: {}",
                    e.safe_operator_line()
                );
                None
            }
        }
    } else {
        None
    };

    // 8. Atomically swap the early HTTPS listener to the live router.
    let router = core.build_router();
    early.swap_router(router);

    // 9. Wait for graceful SIGINT/SIGTERM shutdown.
    shutdown_signal().await;

    let _ = early.shutdown().await;
    if let Some(ms) = membership_srv {
        ms.shutdown().await;
    }
    core.shutdown().await;
    Ok(())
}

fn parse_trusted_proxies(raw: &str) -> Result<TrustedProxySelector, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(TrustedProxySelector::default());
    }
    let parts: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    TrustedProxySelector::from_cidrs(&parts)
        .map_err(|e| CliError::Usage(format!("invalid --trusted-proxy CIDR: {e}")))
}

/// `soundpost backup <take|verify|restore|authority> ...`
pub fn run_backup(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "usage: soundpost backup <take|verify|restore|authority> [flags]".to_owned(),
        ));
    };
    let rest = &args[1..];
    match action {
        "authority" => {
            let Some(sub) = rest.first().map(String::as_str) else {
                return Err(CliError::Usage(
                    "usage: soundpost backup authority <init|verify> --dir DIR --key-file PATH"
                        .to_owned(),
                ));
            };
            let mut fp = FlagParser::new(&["json"], &["dir", "key-file", "installation", "key-id"]);
            fp.parse(&rest[1..])?;
            let dir = fp
                .get_str("dir")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--dir DIR is required".to_owned()))?;
            let key_file = fp
                .get_str("key-file")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--key-file PATH is required".to_owned()))?;
            match sub {
                "init" => {
                    let key_id = fp.get_str("key-id").unwrap_or("backup-k1");
                    let res = sp_app::backup_ops::authority_init(
                        Path::new(dir),
                        Path::new(key_file),
                        fp.get_str("installation"),
                        key_id,
                    )
                    .map_err(CliError::App)?;
                    write_backup_output(out, fp.get_bool("json"), &res, "authority initialized")
                }
                "verify" => {
                    let (res, _, _, _, _) =
                        sp_app::backup_ops::authority_verify(Path::new(dir), Path::new(key_file))
                            .map_err(CliError::App)?;
                    write_backup_output(out, fp.get_bool("json"), &res, "authority verified")
                }
                _ => Err(CliError::Usage(
                    "usage: soundpost backup authority <init|verify> --dir DIR --key-file PATH"
                        .to_owned(),
                )),
            }
        }
        "take" => {
            let mut fp = FlagParser::new(
                &["json"],
                &[
                    "data-dir",
                    "dest",
                    "key-file",
                    "authority-dir",
                    "backup-id",
                    "retention-days",
                ],
            );
            fp.parse(rest)?;
            let data_dir = fp
                .get_str("data-dir")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--data-dir DIR is required".to_owned()))?;
            let dest = fp
                .get_str("dest")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--dest DIR is required".to_owned()))?;
            let key_file = fp
                .get_str("key-file")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--key-file PATH is required".to_owned()))?;
            let retention_days = fp.get_u64("retention-days")?.unwrap_or(14);
            let retention_u16 = u16::try_from(retention_days)
                .map_err(|_| CliError::Usage("invalid --retention-days".to_owned()))?;
            let res = sp_app::backup_ops::backup_take(
                Path::new(data_dir),
                Path::new(dest),
                Path::new(key_file),
                fp.get_str("authority-dir").map(Path::new),
                fp.get_str("backup-id"),
                retention_u16,
            )
            .map_err(CliError::App)?;
            write_backup_output(out, fp.get_bool("json"), &res, "backup complete")
        }
        "verify" => {
            let mut fp = FlagParser::new(
                &["json"],
                &["dest", "key-file", "authority-dir", "backup-id"],
            );
            fp.parse(rest)?;
            let dest = fp
                .get_str("dest")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--dest DIR is required".to_owned()))?;
            let key_file = fp
                .get_str("key-file")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--key-file PATH is required".to_owned()))?;
            let res = sp_app::backup_ops::backup_verify(
                Path::new(dest),
                Path::new(key_file),
                fp.get_str("backup-id"),
                fp.get_str("authority-dir").map(Path::new),
            )
            .map_err(CliError::App)?;
            write_backup_output(out, fp.get_bool("json"), &res, "backup verified")
        }
        "restore" => {
            let mut fp = FlagParser::new(
                &["json"],
                &[
                    "dest",
                    "target-dir",
                    "key-file",
                    "authority-dir",
                    "backup-id",
                    "recovery-admin",
                ],
            );
            fp.parse(rest)?;
            let dest = fp
                .get_str("dest")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--dest DIR is required".to_owned()))?;
            let target_dir = fp
                .get_str("target-dir")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--target-dir DIR is required".to_owned()))?;
            let key_file = fp
                .get_str("key-file")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::Usage("--key-file PATH is required".to_owned()))?;
            let recovery_admin = fp.get_str("recovery-admin").unwrap_or("recovery-admin");
            let res = sp_app::backup_ops::backup_restore(
                Path::new(dest),
                Path::new(target_dir),
                Path::new(key_file),
                fp.get_str("backup-id"),
                fp.get_str("authority-dir").map(Path::new),
                recovery_admin,
            )
            .map_err(CliError::App)?;
            write_backup_output(out, fp.get_bool("json"), &res, "restore complete")
        }
        _ => Err(CliError::Usage(
            "usage: soundpost backup <take|verify|restore|authority> [flags]".to_owned(),
        )),
    }
}

fn write_backup_output(
    out: &mut dyn Write,
    json: bool,
    val: &serde_json::Value,
    label: &str,
) -> Result<(), CliError> {
    if json {
        writeln!(out, "{val}").map_err(|e| CliError::Io(e.to_string()))
    } else {
        writeln!(out, "{label}: {val}").map_err(|e| CliError::Io(e.to_string()))
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
