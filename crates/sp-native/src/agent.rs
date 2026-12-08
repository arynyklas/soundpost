// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Standalone node agent (`soundpost-agent`): strict JSON config loader, HTTPS C03 batch
//! submitter (`hyper` + `hyper-util` + `tokio-rustls` + `rustls`), single-shot `-once` & periodic
//! collection loop, browser deployment flag (`O6-5`), and truthful runtime/browser supplement
//! capabilities (`D10.3-1`, `R09-1`).
//!
//! Accepts ZERO remote commands and reads ZERO process command lines or environments.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_model::{
    ClockDomain as WireClockDomain, Id, Label, Labels, LossReason, LossReport, RouteSlot, Signal,
    WIRE_BATCH_VERSION, WireBatch, WirePayload, WireReceipt, WireRecord, WireResource,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::capability::{BrowserProfilingDeploymentConfig, SupplementCapability};
use crate::host::{
    BoundedLogTailer, FilesystemTarget, HostBatch, HostCollector, HostGroup, HostLogSource,
    HostPolicy, valid_absolute_path,
};

/// Maximum agent configuration file size (1 MiB).
pub const MAX_AGENT_CONFIG_BYTES: usize = 1 << 20;

/// Maximum receipt response body size (1 MiB).
pub const MAX_RECEIPT_BYTES: usize = 1 << 20;

/// Maximum credential token size (4 KiB).
pub const MAX_CREDENTIAL_BYTES: usize = 4096;

/// Typed, content-free agent error (never echoes secrets or full server bodies).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentError {
    Config(String),
    Credential(String),
    Tls(String),
    Transport {
        retryable: bool,
    },
    HttpRefusal {
        status: u16,
        code: String,
        retryable: bool,
    },
    CorruptReceipt,
    StateDir(String),
    CollectionFailed,
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Config(m) => write!(f, "agent: invalid config: {m}"),
            AgentError::Credential(m) => write!(f, "agent: credential error: {m}"),
            AgentError::Tls(m) => write!(f, "agent: tls error: {m}"),
            AgentError::Transport { retryable } => {
                write!(f, "agent: transport unavailable (retryable={retryable})")
            }
            AgentError::HttpRefusal {
                status,
                code,
                retryable,
            } => write!(
                f,
                "agent: ingest refused http_{status} code={code} retryable={retryable}"
            ),
            AgentError::CorruptReceipt => f.write_str("agent: corrupt ingest receipt"),
            AgentError::StateDir(m) => write!(f, "agent: state dir error: {m}"),
            AgentError::CollectionFailed => f.write_str("agent: collection cycle failed"),
        }
    }
}

impl std::error::Error for AgentError {}

/// Parses Go-compatible positive duration strings (`"500ms"`, `"30s"`, `"1m30s"`, `"1h"`).
pub fn parse_duration_str(s: &str) -> Result<Duration, AgentError> {
    let mut rest = s.trim();
    if rest.is_empty() || rest.starts_with('-') || rest.starts_with('+') {
        return Err(AgentError::Config("invalid duration".to_owned()));
    }
    let mut total_ns: u64 = 0;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| AgentError::Config("invalid duration unit".to_owned()))?;
        if num_end == 0 {
            return Err(AgentError::Config("invalid duration number".to_owned()));
        }
        let value: u64 = rest[..num_end]
            .parse()
            .map_err(|_| AgentError::Config("invalid duration number".to_owned()))?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let mult_ns: u64 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(AgentError::Config("invalid duration unit".to_owned())),
        };
        let part_ns = value
            .checked_mul(mult_ns)
            .ok_or_else(|| AgentError::Config("duration overflow".to_owned()))?;
        total_ns = total_ns
            .checked_add(part_ns)
            .ok_or_else(|| AgentError::Config("duration overflow".to_owned()))?;
    }
    Ok(Duration::from_nanos(total_ns))
}

/// Registered resource identity in the agent config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceConfig {
    pub service_id: String,
    pub environment_id: String,
    pub build_id: String,
    pub instance_pseudonym: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Host metric group configuration block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub interval: String,
    pub allow: Vec<String>,
    #[serde(default)]
    pub filesystems: Vec<FilesystemTarget>,
}

impl HostConfig {
    pub fn parsed_interval(&self) -> Result<Duration, AgentError> {
        let d = parse_duration_str(&self.interval)?;
        if d < Duration::from_secs(1) || d > Duration::from_secs(3600) {
            return Err(AgentError::Config(
                "host.interval must be 1s..1h".to_owned(),
            ));
        }
        Ok(d)
    }

    pub fn to_host_policy(&self) -> Result<HostPolicy, AgentError> {
        let mut allow = Vec::with_capacity(self.allow.len());
        for g in &self.allow {
            allow.push(
                HostGroup::parse(g)
                    .map_err(|_| AgentError::Config("unknown host metric group".to_owned()))?,
            );
        }
        let policy = HostPolicy {
            allow,
            filesystems: self.filesystems.clone(),
        };
        policy
            .validate()
            .map_err(|_| AgentError::Config("invalid host policy".to_owned()))?;
        Ok(policy)
    }
}

/// Local operator-owned configuration for `soundpost-agent`.
/// Browser profiling (`browser_profiling`) is strictly a local deployment flag (`O6-5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub version: u32,
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    pub credential_file: String,
    pub state_dir: String,
    pub org: String,
    pub project: String,
    pub source: String,
    pub policy_revision: u64,
    pub resource: ResourceConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostConfig>,
    #[serde(default)]
    pub logs: Vec<HostLogSource>,
    /// Deployment-only browser profiling toggle (`O6-5`; never part of signed policy).
    #[serde(default)]
    pub browser_profiling: BrowserProfilingDeploymentConfig,
}

impl AgentConfig {
    /// Loads and strictly validates an agent JSON config file (<= 1 MiB, `deny_unknown_fields`).
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        let mut f = File::open(path)
            .map_err(|_| AgentError::Config("config file unreadable".to_owned()))?;
        let mut buf = Vec::new();
        (&mut f)
            .take((MAX_AGENT_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| AgentError::Config("config file unreadable".to_owned()))?;
        if buf.len() > MAX_AGENT_CONFIG_BYTES {
            return Err(AgentError::Config("config file too large".to_owned()));
        }
        Self::parse(&buf)
    }

    /// Parses and validates raw JSON bytes strictly (rejects unknown fields & trailing data).
    pub fn parse(raw: &[u8]) -> Result<Self, AgentError> {
        let cfg: Self = serde_json::from_slice(raw)
            .map_err(|_| AgentError::Config("config is not valid for this version".to_owned()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), AgentError> {
        if self.version != 1 {
            return Err(AgentError::Config("version".to_owned()));
        }
        let uri: Uri = self
            .server
            .parse()
            .map_err(|_| AgentError::Config("server must be a valid https origin".to_owned()))?;
        let path = uri.path();
        if uri.scheme_str() != Some("https")
            || uri.host().is_none_or(str::is_empty)
            || uri.authority().is_some_and(|a| a.as_str().contains('@'))
            || uri.query().is_some()
            || (!path.is_empty() && path != "/")
        {
            return Err(AgentError::Config(
                "server must be an https origin without credentials".to_owned(),
            ));
        }
        if !valid_absolute_path(&self.credential_file) {
            return Err(AgentError::Config(
                "credential_file must be absolute".to_owned(),
            ));
        }
        if !valid_absolute_path(&self.state_dir) {
            return Err(AgentError::Config("state_dir must be absolute".to_owned()));
        }
        if let Some(ref ca) = self.ca_file
            && !valid_absolute_path(ca)
        {
            return Err(AgentError::Config("ca_file must be absolute".to_owned()));
        }
        for (field, value) in [
            ("org", self.org.as_str()),
            ("project", self.project.as_str()),
            ("source", self.source.as_str()),
            ("resource.service_id", self.resource.service_id.as_str()),
            (
                "resource.environment_id",
                self.resource.environment_id.as_str(),
            ),
            ("resource.build_id", self.resource.build_id.as_str()),
        ] {
            if value.parse::<Id>().is_err() {
                return Err(AgentError::Config(field.to_owned()));
            }
        }
        if self.policy_revision == 0
            || self.resource.instance_pseudonym.is_empty()
            || self.resource.instance_pseudonym.len() > 256
        {
            return Err(AgentError::Config(
                "policy_revision or resource.instance_pseudonym".to_owned(),
            ));
        }
        if self.host.is_none() && self.logs.is_empty() {
            return Err(AgentError::Config(
                "nothing to collect: configure host or logs".to_owned(),
            ));
        }
        if let Some(ref h) = self.host {
            let _ = h.parsed_interval()?;
            let _ = h.to_host_policy()?;
        }
        let mut seen_logs = BTreeSet::new();
        for log_src in &self.logs {
            log_src
                .validate()
                .map_err(|_| AgentError::Config("invalid log source".to_owned()))?;
            if !seen_logs.insert(log_src.name.as_str()) {
                return Err(AgentError::Config("duplicate log source name".to_owned()));
            }
            if let Some(ref poll) = log_src.poll_interval {
                let d = parse_duration_str(poll)?;
                if d < Duration::from_secs(1) || d > Duration::from_secs(3600) {
                    return Err(AgentError::Config(
                        "poll_interval must be 1s..1h".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn wire_resource(&self) -> Result<WireResource, AgentError> {
        let service_id: Id = self
            .resource
            .service_id
            .parse()
            .map_err(|_| AgentError::Config("resource.service_id".to_owned()))?;
        let environment_id: Id = self
            .resource
            .environment_id
            .parse()
            .map_err(|_| AgentError::Config("resource.environment_id".to_owned()))?;
        let build_id: Id = self
            .resource
            .build_id
            .parse()
            .map_err(|_| AgentError::Config("resource.build_id".to_owned()))?;
        let pairs: Vec<Label> = self
            .resource
            .labels
            .iter()
            .map(|(k, v)| Label {
                name: k.clone(),
                value: v.clone(),
            })
            .collect();
        let labels =
            Labels::new(pairs).map_err(|_| AgentError::Config("resource.labels".to_owned()))?;
        Ok(WireResource {
            service_id,
            environment_id,
            build_id,
            instance_pseudonym: self.resource.instance_pseudonym.clone(),
            labels,
        })
    }
}

/// Reads the source bearer credential file, refusing symlinks, non-regular files, files readable
/// by group/other (`mode & 0o077 != 0` on Unix), oversized files, empty tokens, or tokens
/// containing whitespace/NUL.
pub fn read_credential_file(path: &Path) -> Result<String, AgentError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| AgentError::Credential("credential file unreadable".to_owned()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AgentError::Credential(
            "credential file is not a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(AgentError::Credential(
                "credential file must not be readable by other users".to_owned(),
            ));
        }
    }
    let mut file = File::open(path)
        .map_err(|_| AgentError::Credential("credential file unreadable".to_owned()))?;
    let mut raw = Vec::new();
    (&mut file)
        .take((MAX_CREDENTIAL_BYTES + 16) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| AgentError::Credential("credential file unreadable".to_owned()))?;
    let trimmed = core::str::from_utf8(&raw)
        .map_err(|_| AgentError::Credential("credential is not valid utf8".to_owned()))?
        .trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CREDENTIAL_BYTES
        || trimmed
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0))
    {
        return Err(AgentError::Credential(
            "credential file does not hold a single token".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

// ------------------------------------------------------------------------------------------------
// C03 Submitter Trait & HTTPS Submitter (`hyper` + `hyper-util` + `tokio-rustls` + `rustls`)
// ------------------------------------------------------------------------------------------------

/// Async C03 batch submitter abstraction (allows deterministic mock/in-memory testing).
pub trait BatchSubmitter: Send + Sync {
    fn admit<'a>(
        &'a self,
        batch: &'a WireBatch,
    ) -> Pin<Box<dyn Future<Output = Result<WireReceipt, AgentError>> + Send + 'a>>;
}

/// HTTPS batch submitter posting canonical C03 JSON to `POST /ingest/v1/batches`.
/// Never follows redirects (bearer token never leaves configured origin) and never disables TLS
/// certificate verification.
pub struct HttpsSubmitter {
    host: String,
    port: u16,
    authority: String,
    token: String,
    tls_config: Arc<ClientConfig>,
    timeout: Duration,
}

impl HttpsSubmitter {
    pub fn new(
        server_origin: &str,
        ca_file: Option<&Path>,
        token: String,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let uri: Uri = server_origin
            .parse()
            .map_err(|_| AgentError::Config("invalid server url".to_owned()))?;
        if uri.scheme_str() != Some("https") {
            return Err(AgentError::Config("server must use https".to_owned()));
        }
        let host = uri
            .host()
            .ok_or_else(|| AgentError::Config("missing server host".to_owned()))?
            .to_owned();
        let port = uri.port_u16().unwrap_or(443);
        let authority = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = ca_file {
            let pem_bytes =
                fs::read(ca_path).map_err(|_| AgentError::Tls("ca file unreadable".to_owned()))?;
            let mut added = 0usize;
            for cert in CertificateDer::pem_slice_iter(&pem_bytes) {
                let cert = cert.map_err(|_| AgentError::Tls("invalid ca pem".to_owned()))?;
                roots
                    .add(cert)
                    .map_err(|_| AgentError::Tls("invalid ca cert".to_owned()))?;
                added += 1;
            }
            if added == 0 {
                return Err(AgentError::Tls("ca file holds no certificate".to_owned()));
            }
        } else {
            const SYSTEM_CA_BUNDLES: &[&str] = &[
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem",
            ];
            let mut added = 0usize;
            for bundle in SYSTEM_CA_BUNDLES {
                if let Ok(pem_bytes) = fs::read(bundle) {
                    for cert in CertificateDer::pem_slice_iter(&pem_bytes).flatten() {
                        if roots.add(cert).is_ok() {
                            added += 1;
                        }
                    }
                    if added > 0 {
                        break;
                    }
                }
            }
            if added == 0 {
                return Err(AgentError::Tls(
                    "no system root certificates available; specify ca_file".to_owned(),
                ));
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| AgentError::Tls("tls protocol configuration failed".to_owned()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            host,
            port,
            authority,
            token,
            tls_config: Arc::new(tls_config),
            timeout: if timeout.is_zero() {
                Duration::from_secs(30)
            } else {
                timeout
            },
        })
    }

    async fn admit_inner(&self, batch: &WireBatch) -> Result<WireReceipt, AgentError> {
        let body_bytes = batch
            .encode_canonical_json()
            .map_err(|_| AgentError::Config("batch validation failed".to_owned()))?;
        let connect_host = self.host.trim_start_matches('[').trim_end_matches(']');
        let server_name = ServerName::try_from(connect_host.to_owned())
            .map_err(|_| AgentError::Tls("invalid server name".to_owned()))?;

        let fut = async {
            let tcp = TcpStream::connect((connect_host, self.port))
                .await
                .map_err(|_| AgentError::Transport { retryable: true })?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| AgentError::Transport { retryable: true })?;
            let io = TokioIo::new(tls);
            let (mut sender, conn) = http1::handshake(io)
                .await
                .map_err(|_| AgentError::Transport { retryable: true })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let req = Request::builder()
                .method(Method::POST)
                .uri("/ingest/v1/batches")
                .header("host", &self.authority)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", self.token))
                .header("user-agent", "soundpost-agent")
                .header("connection", "close")
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|_| AgentError::Config("request build failed".to_owned()))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|_| AgentError::Transport { retryable: true })?;
            let status = resp.status();
            let collected = Limited::new(resp.into_body(), MAX_RECEIPT_BYTES)
                .collect()
                .await
                .map_err(|_| AgentError::Transport { retryable: true })?
                .to_bytes();
            if status != StatusCode::OK {
                return Err(map_http_refusal(status.as_u16(), &collected));
            }
            let receipt =
                WireReceipt::decode_json(&collected).map_err(|_| AgentError::CorruptReceipt)?;
            if receipt.batch_id != batch.id {
                return Err(AgentError::CorruptReceipt);
            }
            Ok(receipt)
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| AgentError::Transport { retryable: true })?
    }
}

impl BatchSubmitter for HttpsSubmitter {
    fn admit<'a>(
        &'a self,
        batch: &'a WireBatch,
    ) -> Pin<Box<dyn Future<Output = Result<WireReceipt, AgentError>> + Send + 'a>> {
        Box::pin(self.admit_inner(batch))
    }
}

#[derive(Deserialize)]
struct RefusalBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    retryable: bool,
}

fn map_http_refusal(status: u16, raw: &[u8]) -> AgentError {
    let parsed = serde_json::from_slice::<RefusalBody>(raw).ok();
    let code = parsed
        .as_ref()
        .map(|b| b.code.as_str())
        .filter(|c| {
            matches!(
                *c,
                "invalid"
                    | "unauthenticated"
                    | "forbidden"
                    | "conflict"
                    | "too_large"
                    | "unsupported"
                    | "quota"
                    | "unavailable"
                    | "timeout"
                    | "cancelled"
                    | "stale"
                    | "not_found"
                    | "corrupt"
            )
        })
        .unwrap_or("unavailable")
        .to_owned();
    let retryable = parsed.is_some_and(|b| b.retryable) || status == 429 || status >= 500;
    AgentError::HttpRefusal {
        status,
        code,
        retryable,
    }
}

// ------------------------------------------------------------------------------------------------
// Standalone Agent Runner
// ------------------------------------------------------------------------------------------------

/// Outcome of one agent collection cycle (`-once` or periodic tick).
#[derive(Clone, Debug, Default)]
pub struct CycleReport {
    pub at_ns: i64,
    pub host_samples: usize,
    pub log_records: usize,
    pub batches_submitted: usize,
    pub batches_admitted: usize,
    pub capabilities_sent: bool,
    pub capabilities_failed: bool,
    pub failed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TransportLossWindow {
    count: u64,
    start_ns: i64,
    end_ns: i64,
}

/// Standalone Soundpost node agent (`soundpost-agent`).
pub struct Agent {
    config: AgentConfig,
    resource: WireResource,
    project: Id,
    source: Id,
    producer: Id,
    host_id: Id,
    boot_id: Id,
    epoch: u64,
    seq: u64,
    collector: HostCollector,
    host_policy: Option<HostPolicy>,
    host_interval: Duration,
    log_tailers: Vec<BoundedLogTailer>,
    supplements: Vec<SupplementCapability>,
    submitter: Arc<dyn BatchSubmitter>,
    loss: TransportLossWindow,
}

impl Agent {
    /// Builds a production [`Agent`] from [`AgentConfig`], reading its credential file and
    /// creating the HTTPS submitter.
    pub fn from_config(config: AgentConfig) -> Result<Self, AgentError> {
        config.validate()?;
        let token = read_credential_file(Path::new(&config.credential_file))?;
        let submitter = HttpsSubmitter::new(
            &config.server,
            config.ca_file.as_deref().map(Path::new),
            token,
            Duration::from_secs(30),
        )?;
        Self::with_submitter(config, Arc::new(submitter), HostCollector::new())
    }

    /// Builds an [`Agent`] with an injectable [`BatchSubmitter`] and [`HostCollector`].
    pub fn with_submitter(
        config: AgentConfig,
        submitter: Arc<dyn BatchSubmitter>,
        collector: HostCollector,
    ) -> Result<Self, AgentError> {
        config.validate()?;
        fs::create_dir_all(&config.state_dir)
            .map_err(|_| AgentError::StateDir("state directory unusable".to_owned()))?;
        let resource = config.wire_resource()?;
        let project: Id = config
            .project
            .parse()
            .map_err(|_| AgentError::Config("project".to_owned()))?;
        let source: Id = config
            .source
            .parse()
            .map_err(|_| AgentError::Config("source".to_owned()))?;

        let (producer, host_id) = load_or_create_identity(
            Path::new(&config.state_dir),
            &config.resource.instance_pseudonym,
        )?;
        let boot_id = derive_boot_id(&config.resource.instance_pseudonym);

        let (host_policy, host_interval) = match &config.host {
            Some(h) => (Some(h.to_host_policy()?), h.parsed_interval()?),
            None => (None, Duration::from_secs(60)),
        };

        let mut log_tailers = Vec::with_capacity(config.logs.len());
        for src in &config.logs {
            let tailer = BoundedLogTailer::new(src.clone())
                .map_err(|_| AgentError::Config("invalid log source".to_owned()))?;
            log_tailers.push(tailer);
        }

        // Default truthful browser supplement capability tied strictly to deployment flag (`O6-5`).
        let browser_cap = SupplementCapability::browser(
            config.browser_profiling,
            "1",
            std::env::consts::OS,
            std::env::consts::ARCH,
            resource.build_id,
            crate::capability::SupplementKind::SampledCpu,
            false,
        );

        Ok(Self {
            config,
            resource,
            project,
            source,
            producer,
            host_id,
            boot_id,
            epoch: 1,
            seq: 1,
            collector,
            host_policy,
            host_interval,
            log_tailers,
            supplements: vec![browser_cap],
            submitter,
            loss: TransportLossWindow::default(),
        })
    }

    /// Registers additional runtime/browser supplement capability statements (`D10.3-1`, `R09-1`).
    pub fn set_supplements(&mut self, supplements: Vec<SupplementCapability>) {
        self.supplements = supplements;
    }

    pub fn browser_profiling_enabled(&self) -> bool {
        self.config.browser_profiling.enabled
    }

    fn next_id(&mut self) -> Id {
        self.seq += 1;
        derived_id("rec", &self.config.resource.instance_pseudonym, self.seq)
    }

    fn clock_domain(&self) -> WireClockDomain {
        WireClockDomain::BootMonotonic {
            host: self.host_id,
            boot: self.boot_id,
        }
    }

    /// Executes one full collection and submission cycle (`-once`).
    pub async fn cycle(&mut self) -> CycleReport {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(1);
        let mut rep = CycleReport {
            at_ns: now_ns,
            ..CycleReport::default()
        };
        let mut cap_records: Vec<WireRecord> = Vec::new();
        let ttl_ns = (self.host_interval * 3)
            .max(Duration::from_secs(60))
            .as_nanos() as i64;
        let clock_domain = self.clock_domain();
        let build_id = self.resource.build_id;
        let resource = self.resource.clone();

        if let Some(policy) = self.host_policy.clone() {
            match self.collector.collect(&policy) {
                Ok(batch) => {
                    rep.host_samples = batch.samples.len();
                    self.submit_host_batch(
                        &batch,
                        &resource,
                        ttl_ns,
                        &clock_domain,
                        build_id,
                        &mut cap_records,
                        &mut rep,
                    )
                    .await;
                }
                Err(_) => {
                    rep.failed = true;
                }
            }
        }

        // Poll bounded policy-approved log tailers.
        let mut log_records = Vec::new();
        let mut log_failed = false;
        for tailer in &mut self.log_tailers {
            let mut next_seq = self.seq;
            let inst = self.config.resource.instance_pseudonym.clone();
            match tailer.poll_records(&resource, now_ns, || {
                next_seq += 1;
                derived_id("log", &inst, next_seq)
            }) {
                Ok(mut recs) => {
                    self.seq = next_seq;
                    log_records.append(&mut recs);
                }
                Err(_) => {
                    log_failed = true;
                }
            }
        }
        if log_failed {
            rep.failed = true;
        }
        if !log_records.is_empty() {
            rep.log_records = log_records.len();
            let batch_id = self.next_id();
            let batch = WireBatch {
                version: WIRE_BATCH_VERSION,
                project: self.project,
                source: self.source,
                producer: self.producer,
                id: batch_id,
                policy_revision: self.config.policy_revision,
                route_slot: RouteSlot::new(0).expect("slot 0 valid"),
                records: log_records,
            };
            rep.batches_submitted += 1;
            match self.submitter.admit(&batch).await {
                Ok(_) => rep.batches_admitted += 1,
                Err(_) => rep.failed = true,
            }
        }

        // Append truthful runtime/browser supplement capabilities (`D10.3-1`, `R09-1`, `O6-5`).
        for sup in &self.supplements.clone() {
            if let Ok(cap) = sup.to_wire_capability(clock_domain.clone(), now_ns + ttl_ns) {
                let id = self.next_id();
                cap_records.push(WireRecord {
                    id,
                    kind: Signal::Capability,
                    observed_at_ns: now_ns,
                    resource: resource.clone(),
                    payload: WirePayload::Capability(cap),
                });
            }
        }

        if !cap_records.is_empty() {
            let batch_id = self.next_id();
            let batch = WireBatch {
                version: WIRE_BATCH_VERSION,
                project: self.project,
                source: self.source,
                producer: self.producer,
                id: batch_id,
                policy_revision: self.config.policy_revision,
                route_slot: RouteSlot::new(0).expect("slot 0 valid"),
                records: cap_records,
            };
            rep.batches_submitted += 1;
            match self.submitter.admit(&batch).await {
                Ok(_) => {
                    rep.batches_admitted += 1;
                    rep.capabilities_sent = true;
                }
                Err(_) => {
                    rep.capabilities_failed = true;
                    rep.failed = true;
                }
            }
        }

        rep
    }

    #[allow(clippy::too_many_arguments)]
    async fn submit_host_batch(
        &mut self,
        batch: &HostBatch,
        resource: &WireResource,
        ttl_ns: i64,
        clock_domain: &WireClockDomain,
        build_id: Id,
        cap_records: &mut Vec<WireRecord>,
        rep: &mut CycleReport,
    ) {
        let inst = self.config.resource.instance_pseudonym.clone();
        let mut next_seq = self.seq;
        let metric_recs = match batch.metric_records(resource, || {
            next_seq += 1;
            derived_id("met", &inst, next_seq)
        }) {
            Ok(r) => {
                self.seq = next_seq;
                r
            }
            Err(_) => {
                rep.failed = true;
                return;
            }
        };
        let mut cap_seq = self.seq;
        if let Ok(mut caps) =
            batch.capability_records(resource, ttl_ns, clock_domain, build_id, || {
                cap_seq += 1;
                derived_id("cap", &inst, cap_seq)
            })
        {
            self.seq = cap_seq;
            cap_records.append(&mut caps);
        }

        if metric_recs.is_empty() {
            return;
        }
        let mut admitted_any = false;
        for chunk in metric_recs.chunks(512) {
            let batch_id = self.next_id();
            let wire = WireBatch {
                version: WIRE_BATCH_VERSION,
                project: self.project,
                source: self.source,
                producer: self.producer,
                id: batch_id,
                policy_revision: self.config.policy_revision,
                route_slot: RouteSlot::new(0).expect("slot 0 valid"),
                records: chunk.to_vec(),
            };
            rep.batches_submitted += 1;
            match self.submitter.admit(&wire).await {
                Ok(_) => {
                    rep.batches_admitted += 1;
                    admitted_any = true;
                }
                Err(_) => {
                    if self.loss.count == 0 {
                        self.loss.start_ns = batch.at_ns;
                    }
                    self.loss.count += chunk.len() as u64;
                    self.loss.end_ns = batch.at_ns;
                    rep.failed = true;
                }
            }
        }
        if admitted_any && self.loss.count > 0 {
            let loss_id = self.next_id();
            let batch_id = self.next_id();
            let loss_rec = WireRecord {
                id: loss_id,
                kind: Signal::Loss,
                observed_at_ns: self.loss.end_ns,
                resource: resource.clone(),
                payload: WirePayload::Loss(LossReport {
                    source: self.source,
                    producer: self.producer,
                    producer_epoch: self.epoch,
                    start_ns: self.loss.start_ns,
                    end_ns: self.loss.end_ns,
                    signal: Signal::Metric,
                    reason: LossReason::ExportTimeout,
                    count: self.loss.count,
                    last_acked_cursor: None,
                    queue_limit_bytes: 0,
                    queue_limit_records: 0,
                }),
            };
            let loss_batch = WireBatch {
                version: WIRE_BATCH_VERSION,
                project: self.project,
                source: self.source,
                producer: self.producer,
                id: batch_id,
                policy_revision: self.config.policy_revision,
                route_slot: RouteSlot::new(0).expect("slot 0 valid"),
                records: vec![loss_rec],
            };
            if self.submitter.admit(&loss_batch).await.is_ok() {
                self.loss = TransportLossWindow::default();
            }
        }
    }

    /// Runs the periodic collection loop until `shutdown` resolves.
    pub async fn run_until<F>(&mut self, shutdown: F) -> Result<(), AgentError>
    where
        F: Future<Output = ()>,
    {
        let mut interval = tokio::time::interval(self.host_interval);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    return Ok(());
                }
                _ = interval.tick() => {
                    let _ = self.cycle().await;
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedIdentity {
    producer: String,
    host: String,
}

fn load_or_create_identity(state_dir: &Path, seed: &str) -> Result<(Id, Id), AgentError> {
    let path = state_dir.join("identity.json");
    match fs::read(&path) {
        Ok(raw) => {
            let parsed: PersistedIdentity = serde_json::from_slice(&raw)
                .map_err(|_| AgentError::StateDir("identity file is corrupt".to_owned()))?;
            let producer: Id = parsed
                .producer
                .parse()
                .map_err(|_| AgentError::StateDir("identity file is corrupt".to_owned()))?;
            let host: Id = parsed
                .host
                .parse()
                .map_err(|_| AgentError::StateDir("identity file is corrupt".to_owned()))?;
            Ok((producer, host))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let now_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1);
            let pid = std::process::id() as u64;
            let producer = derived_id("producer", seed, now_nanos ^ pid);
            let host = derived_id("host", seed, now_nanos.wrapping_add(pid).wrapping_add(1));
            let payload = PersistedIdentity {
                producer: producer.to_string(),
                host: host.to_string(),
            };
            let raw = serde_json::to_vec(&payload)
                .map_err(|_| AgentError::StateDir("identity serialize failed".to_owned()))?;
            fs::write(&path, raw)
                .map_err(|_| AgentError::StateDir("identity file not writable".to_owned()))?;
            Ok((producer, host))
        }
        Err(_) => Err(AgentError::StateDir("identity file unreadable".to_owned())),
    }
}

fn derive_boot_id(fallback_seed: &str) -> Id {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let mut h = Sha256::new();
            h.update(b"soundpost.agent.boot.v1\0");
            h.update(trimmed.as_bytes());
            let sum = h.finalize();
            let mut id = [0u8; 16];
            id.copy_from_slice(&sum[..16]);
            if id != [0u8; 16]
                && let Ok(parsed) = Id::from_bytes(id)
            {
                return parsed;
            }
        }
    }
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    derived_id("boot_epoch", fallback_seed, epoch)
}

fn derived_id(tag: &str, seed: &str, counter: u64) -> Id {
    let mut h = Sha256::new();
    h.update(b"soundpost.agent.v1\0");
    h.update(tag.as_bytes());
    h.update(b"\0");
    h.update(seed.as_bytes());
    h.update(counter.to_le_bytes());
    let sum = h.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&sum[..16]);
    if raw == [0u8; 16] {
        raw[0] = 1;
    }
    Id::from_bytes(raw).expect("non-zero 16-byte Id")
}
