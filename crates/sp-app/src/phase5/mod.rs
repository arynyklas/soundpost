// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 5 production runtime and backend mounts for `WorkflowBackend`, `ArtifactsBackend`,
//! `ConsoleBackend`, durable 256 KiB artifact fragments, sandboxed `soundpost-symbolicate`
//! worker discovery, and background outbox delivery (`plan5` Task 5.8-A).

#![forbid(unsafe_code)]

pub mod artifacts_backend;
pub mod backup_ops;
pub mod console_backend;
pub mod outbox_worker;
pub mod state_store;
pub mod workflow_backend;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sp_artifacts::artifacts::{ArtifactService, DiskBackedBlobStore};
use sp_artifacts::replays::MemoryReplayControl;
use sp_artifacts::symbolicate::{SymbolicateConfig, SymbolicateService};
use sp_auth::service::AuthStore;
use sp_auth::{Permission, Scope};
use sp_control::command::{Body, CommandScope, Precondition};
use sp_control::store::ControlDomain;
use sp_control::workflow_ledger::{
    IncidentStatus, IssueStatus, JobAttemptState, JobRunState, OutboxIntentKind, OutboxIntentSpec,
};
use sp_durablefs::DurableDisk;
use sp_httpapi::fault_table::HttpFault;
use sp_model::{Cause, Id, InvalidReason, Payload, Record, WireBatch, WirePayload, WireRecord};
use sp_replica::engine::ScannedRow;
use sp_sim::{Clock, Disk, DiskResult};
use sp_workflow::WorkflowError;
use sp_workflow::exports::{ExportLimits, ExportManager};
use sp_workflow::incidents::{
    ActionOrigin, ConditionFreshness, ConditionState, HumanStatus, ImpactSeverity, ImpactSnapshot,
    IncidentAction, IncidentActionKind, IncidentState, IncidentTarget, ProjectIncidentBook,
    TimelineEntry, apply_incident_action,
};
use sp_workflow::issues::{
    AncestryStatus, GROUPING_VERSION_V1, GroupingFrame, GroupingOccurrence, Issue, IssueBook,
    IssueEvidence, IssueWorkflow, fingerprint_v1, ingest_issue_evidence,
};
use sp_workflow::jobs::{
    Attempt, AttemptState, JobAttemptEvent, JobBook, JobDefinition, JobRun, JobState,
    OverlapPolicy, RunStatus, ScheduleKey, TerminalOutcome, reduce_job_event,
};
use sp_workflow::notify::NotificationPolicyConfig;
use sp_workflow::releases::{DeployRecord, ReleaseGraph, ReleaseRecord};
use state_store::{
    Phase5StateStore, RegressionExplanationRecord, SealedPhase5Secrets, StoredAttemptCorrection,
    StoredJobDefinitionMeta, StoredJobObserverEvidence, StoredNotificationPolicy,
};
use tokio::task::JoinHandle;

use crate::error::AppError;
use crate::node::AppCore;
pub use artifacts_backend::AppArtifactsBackend;
use artifacts_backend::{AppArtifactAuthorizer, AppArtifactControl, SharedBlobStore};
pub use console_backend::AppConsoleBackend;
pub use outbox_worker::{run_outbox_pass_once, spawn_outbox_worker};
pub use workflow_backend::AppWorkflowBackend;

pub(crate) fn state_policy_epoch(state: &sp_control::state::ControlState, org: Id) -> u64 {
    state
        .authority()
        .org(org)
        .map_or(1, |a| a.policy_epoch.max(1))
}

pub(crate) fn state_delete_generation(state: &sp_control::state::ControlState, org: Id) -> u64 {
    let key = format!("auth/orgm/{org}");
    state
        .instances()
        .get(&key)
        .and_then(|rec| serde_json::from_slice::<serde_json::Value>(&rec.value).ok())
        .and_then(|v| {
            v.get("delete_generation")
                .and_then(serde_json::Value::as_u64)
        })
        .unwrap_or(0)
}

pub(crate) fn state_org_closing(state: &sp_control::state::ControlState, org: Id) -> bool {
    state.authority().org(org).is_some_and(|a| a.closing)
}

pub(crate) fn state_project_closing(
    state: &sp_control::state::ControlState,
    org: Id,
    project: Id,
) -> bool {
    state
        .authority()
        .projects()
        .get(&(org, project))
        .is_some_and(|a| a.closing)
}

/// Wraps a [`DurableDisk`] for [`DiskBackedBlobStore`] while keeping at most one open file
/// descriptor per path (avoiding FD accumulation across repeated artifact uploads on Linux).
pub struct ClosingDiskAdapter<D>
where
    D: DurableDisk + Send,
    D::File: Send,
{
    inner: D,
    open_files: BTreeMap<PathBuf, D::File>,
}

impl<D> ClosingDiskAdapter<D>
where
    D: DurableDisk + Send,
    D::File: Send,
{
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            open_files: BTreeMap::new(),
        }
    }
}

impl<D> Disk for ClosingDiskAdapter<D>
where
    D: DurableDisk + Send,
    D::File: Send,
{
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        if let Some(prev) = self.open_files.remove(path) {
            self.inner.close(prev);
        }
        let f = self.inner.create(path)?;
        self.open_files.insert(path.to_path_buf(), f);
        Ok(f)
    }

    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        if let Some(&existing) = self.open_files.get(path) {
            return Ok(existing);
        }
        let f = self.inner.open(path)?;
        self.open_files.insert(path.to_path_buf(), f);
        Ok(f)
    }

    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.inner.len(file)
    }

    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }

    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }

    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.write_all_at(file, offset, data)
    }

    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.inner.sync_data(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.inner.sync_dir(dir)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        if let Some(prev) = self.open_files.remove(from) {
            self.inner.close(prev);
        }
        if let Some(prev) = self.open_files.remove(to) {
            self.inner.close(prev);
        }
        self.inner.rename(from, to)
    }

    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        if let Some(prev) = self.open_files.remove(path) {
            self.inner.close(prev);
        }
        self.inner.remove(path)
    }

    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }

    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

/// Discovers the `soundpost-symbolicate` worker binary using:
/// 1. Explicit `--symbolicate-bin` configuration,
/// 2. `SOUNDPOST_SYMBOLICATE_BIN` environment variable,
/// 3. Sibling `soundpost-symbolicate` beside `current_exe()`,
/// 4. Parent directory of `current_exe()` (covers Cargo `target/<profile>/deps/<test>` binaries).
pub fn discover_symbolicate_bin(configured: Option<&Path>) -> PathBuf {
    if let Some(p) = configured
        && !p.as_os_str().is_empty()
    {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("SOUNDPOST_SYMBOLICATE_BIN")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p);
    }
    if let Ok(exe) = std::env::current_exe() {
        let bin_name = if cfg!(windows) {
            "soundpost-symbolicate.exe"
        } else {
            "soundpost-symbolicate"
        };
        if let Some(parent) = exe.parent() {
            let sibling = parent.join(bin_name);
            if sibling.is_file() {
                return sibling;
            }
            if let Some(grandparent) = parent.parent() {
                let up = grandparent.join(bin_name);
                if up.is_file() {
                    return up;
                }
            }
        }
    }
    PathBuf::from("soundpost-symbolicate")
}

/// Stored GitLab project integration settings (write-only token is never serialized into reads).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GitLabProjectConfig {
    pub base_url: String,
    pub project_path: String,
    pub enabled: bool,
    pub has_token: bool,
    #[serde(default, skip_serializing)]
    pub token_secret: Option<String>,
    pub updated_at_ns: i64,
}

/// Write-only destination secret record kept out of admin/destination read responses.
#[derive(Clone, Debug, Default)]
pub struct DestinationSecretRecord {
    pub secret: String,
}

/// Audited job manual correction entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobCorrectionEntry {
    pub correction_id: String,
    pub job_id: String,
    pub run_id: Option<String>,
    pub kind: String,
    pub actor: String,
    pub reason: String,
    pub recorded_at_ns: i64,
    pub details: serde_json::Value,
}

/// One project-to-GitLab mapping inside an organization's GitLab connection (`O92-1`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GitLabProjectMapping {
    pub project_id: String,
    pub gitlab_project: String,
    #[serde(default)]
    pub create_from: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
}

/// Org-scoped GitLab connection settings (write-only token is never serialized into reads).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GitLabOrgConfig {
    pub base_url: String,
    pub enabled: bool,
    #[serde(default)]
    pub mappings: Vec<GitLabProjectMapping>,
    pub has_token: bool,
    #[serde(default, skip_serializing)]
    pub token_secret: Option<String>,
    #[serde(default)]
    pub token_expires_at: Option<String>,
    #[serde(default)]
    pub token_scopes: Vec<String>,
    pub updated_at_ns: i64,
}

/// Serde helpers for `sp_model::Id` and `sp_model::SpanId` (canonical lowercase hex).
pub(crate) mod serde_id {
    use serde::{Deserialize, Deserializer, Serializer};
    use sp_model::{Id, SpanId};

    pub fn serialize<S: Serializer>(id: &Id, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&id.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Id, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse::<Id>().map_err(serde::de::Error::custom)
    }

    pub mod opt_span_id {
        use super::*;

        pub fn serialize<S: Serializer>(v: &Option<SpanId>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(sid) => s.serialize_str(&sid.to_string()),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SpanId>, D::Error> {
            let raw = Option::<String>::deserialize(d)?;
            match raw {
                Some(s) if !s.is_empty() => s
                    .parse::<SpanId>()
                    .map(Some)
                    .map_err(serde::de::Error::custom),
                _ => Ok(None),
            }
        }
    }
}

/// Stored GitLab entity link state (supports both `linked` and `unknown` outcomes for recheck).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GitLabEntityLinkState {
    #[serde(with = "serde_id")]
    pub org: Id,
    #[serde(with = "serde_id")]
    pub project: Id,
    pub kind: String,
    #[serde(with = "serde_id")]
    pub entity_id: Id,
    pub state: String,
    pub gitlab_project: String,
    pub iid: u64,
    pub url: String,
    pub marker: String,
    #[serde(default)]
    pub code: Option<String>,
}

/// External issue creation audit event recorded on an incident timeline (`external_begin`/`external_end`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncidentExternalEvent {
    pub kind: String,
    pub at_ns: i64,
    pub actor: String,
    pub provider: String,
    pub result: Option<String>,
    pub project: Option<String>,
    pub iid: Option<u64>,
    pub url: Option<String>,
    pub code: Option<String>,
    #[serde(default)]
    pub after_book_version: u64,
}

/// Persisted event webhook endpoint metadata (`O93-1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventWebhookMeta {
    #[serde(with = "serde_id")]
    pub id: Id,
    #[serde(with = "serde_id")]
    pub org: Id,
    #[serde(with = "serde_id")]
    pub project: Id,
    pub name: String,
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub version: u64,
    #[serde(default)]
    pub secret_rotated_at_ns: Option<i64>,
    #[serde(default)]
    pub previous_secret_until_ns: Option<i64>,
}

/// Durable event webhook delivery attempt record (`O93-1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredEventDelivery {
    #[serde(with = "serde_id")]
    pub id: Id,
    #[serde(with = "serde_id")]
    pub org: Id,
    #[serde(with = "serde_id")]
    pub project: Id,
    #[serde(with = "serde_id")]
    pub endpoint_id: Id,
    pub event: String,
    pub entity_kind: String,
    #[serde(with = "serde_id")]
    pub entity_id: Id,
    pub payload: Vec<u8>,
    pub phase: String,
    pub status: String,
    #[serde(default)]
    pub code: Option<String>,
    pub attempts: u32,
    #[serde(default)]
    pub uncertain: bool,
    #[serde(default)]
    pub possible_duplicate: bool,
    #[serde(default)]
    pub last_outcome: Option<String>,
    #[serde(default)]
    pub last_code: Option<String>,
    #[serde(default)]
    pub last_at_ns: Option<i64>,
    #[serde(default)]
    pub next_at_ns: Option<i64>,
    pub eligible_at_ns: i64,
}

/// Live outbox delivery attempt metadata surfaced on incident & queue views.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxDeliveryMeta {
    #[serde(with = "serde_id")]
    pub intent_id: Id,
    #[serde(with = "serde_id")]
    pub delivery_id: Id,
    #[serde(with = "serde_id")]
    pub org: Id,
    #[serde(with = "serde_id")]
    pub project: Id,
    #[serde(with = "serde_id")]
    pub incident_id: Id,
    pub kind: String,
    pub route: String,
    pub phase: String,
    pub status: String,
    pub attempts: u32,
    pub last_outcome: Option<String>,
    pub last_code: Option<String>,
    pub last_at_ns: Option<i64>,
    pub eligible_at_ns: i64,
}

/// Shared Phase 5 runtime state hosted on [`AppCore`].
pub struct Phase5Runtime<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub state_store: Arc<Phase5StateStore>,
    pub blobs: Arc<DiskBackedBlobStore<ClosingDiskAdapter<D>>>,
    pub artifacts_control: AppArtifactControl<D>,
    pub artifacts_authorizer: AppArtifactAuthorizer<D>,
    pub artifacts:
        Arc<ArtifactService<SharedBlobStore<D>, AppArtifactControl<D>, AppArtifactAuthorizer<D>>>,
    pub symbolicator: Arc<
        SymbolicateService<SharedBlobStore<D>, AppArtifactControl<D>, AppArtifactAuthorizer<D>>,
    >,
    pub symbolicate_bin: PathBuf,
    pub symbolicate_cgroup_root: Option<PathBuf>,
    pub replay_control: Arc<MemoryReplayControl>,
    pub exports: Mutex<ExportManager>,
    pub export_id_aliases: Mutex<BTreeMap<String, String>>,
    pub incident_book: Mutex<ProjectIncidentBook>,
    pub incident_action_reasons: Mutex<BTreeMap<(String, String, String, u64), String>>,
    pub issue_book: Mutex<IssueBook>,
    pub issue_regressions: Mutex<BTreeMap<(Id, Id, Id), Vec<RegressionExplanationRecord>>>,
    pub occurrence_releases: Mutex<BTreeMap<(Id, Id, String), Option<String>>>,
    pub job_book: Mutex<JobBook>,
    pub job_definitions: Mutex<BTreeMap<(Id, Id, Id), JobDefinition>>,
    pub job_definition_meta: Mutex<BTreeMap<(Id, Id, Id), StoredJobDefinitionMeta>>,
    pub job_observers: Mutex<BTreeMap<(Id, Id, Id), StoredJobObserverEvidence>>,
    pub job_attempt_corrections: Mutex<BTreeMap<(Id, Id, Id), Vec<StoredAttemptCorrection>>>,
    pub job_project_max_event_ns: Mutex<BTreeMap<(Id, Id), i64>>,
    pub job_corrections: Mutex<BTreeMap<(Id, Id, Id), Vec<JobCorrectionEntry>>>,
    pub job_schedule_evidence: Mutex<BTreeMap<(Id, Id, Id), Vec<serde_json::Value>>>,
    pub notification_policies: Mutex<BTreeMap<(Id, Id), StoredNotificationPolicy>>,
    pub destination_commands: Mutex<BTreeMap<(Id, String), serde_json::Value>>,
    pub destination_secrets: Mutex<BTreeMap<(Id, Id), DestinationSecretRecord>>,
    pub outbox_delivery_meta: Mutex<BTreeMap<(Id, Id), OutboxDeliveryMeta>>,
    pub webhook_secrets: Mutex<BTreeMap<(Id, Id, Id), String>>,
    pub previous_webhook_secrets: Mutex<BTreeMap<(Id, Id), (String, i64)>>,
    pub event_webhook_meta: Mutex<BTreeMap<(Id, Id), EventWebhookMeta>>,
    pub event_deliveries: Mutex<BTreeMap<(Id, Id), StoredEventDelivery>>,
    pub gitlab_configs: Mutex<BTreeMap<(Id, Id), GitLabProjectConfig>>,
    pub gitlab_org_configs: Mutex<BTreeMap<Id, GitLabOrgConfig>>,
    pub gitlab_entity_links: Mutex<BTreeMap<(Id, Id, String, Id), GitLabEntityLinkState>>,
    pub incident_external_events: Mutex<BTreeMap<(Id, Id, Id), Vec<IncidentExternalEvent>>>,
    pub outbox_handle: Mutex<Option<JoinHandle<()>>>,
}

impl<D> Phase5Runtime<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    /// Opens durable artifact fragment storage, hydrates Phase 5 workflow books and sealed
    /// write-only secrets from [`ControlDomain`] + [`Phase5StateStore`], and initializes the
    /// `soundpost-symbolicate` subprocess pool.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        data_dir: &Path,
        envelope_key: [u8; 32],
        artifacts_disk: D,
        control: Arc<Mutex<ControlDomain<D>>>,
        auth: Arc<
            Mutex<sp_auth::service::AuthService<crate::registry_store::ControlRegistryStore<D>>>,
        >,
        clock: Arc<dyn Clock + Send + Sync>,
        symbolicate_bin_opt: Option<&Path>,
        symbolicate_cgroup_root: Option<PathBuf>,
    ) -> Result<Arc<Self>, AppError> {
        let state_store = Arc::new(Phase5StateStore::open(data_dir, envelope_key)?);
        let adapter = ClosingDiskAdapter::new(artifacts_disk);
        let blobs = Arc::new(
            DiskBackedBlobStore::open(Arc::new(Mutex::new(adapter)))
                .map_err(|e| AppError::InvalidConfig(format!("open artifact blob store: {e}")))?,
        );
        let shared_blobs = SharedBlobStore::new(blobs.clone());
        let artifacts_control =
            AppArtifactControl::new(control.clone(), clock.clone(), state_store.clone());
        let artifacts_authorizer =
            AppArtifactAuthorizer::new(control.clone(), auth.clone(), clock.clone());
        let artifacts = Arc::new(ArtifactService::new(
            shared_blobs,
            artifacts_control.clone(),
            artifacts_authorizer.clone(),
        ));

        let symbolicate_bin = discover_symbolicate_bin(symbolicate_bin_opt);
        let mut sym_cfg = SymbolicateConfig::new(&symbolicate_bin);
        sym_cfg.cgroup_root = symbolicate_cgroup_root.clone();
        let symbolicator = Arc::new(
            SymbolicateService::new(
                artifacts.clone(),
                Arc::new(artifacts_control.clone()),
                sym_cfg,
            )
            .map_err(|e| AppError::InvalidConfig(format!("init symbolicator: {e}")))?,
        );

        let exports = ExportManager::new(ExportLimits::default())
            .map_err(|e| AppError::InvalidConfig(format!("init export manager: {e}")))?;

        let (
            incident_book,
            issue_book,
            job_book,
            job_definitions,
            replay_control,
            mut gitlab_configs,
        ) = hydrate_from_control(&control, &state_store);

        let issue_regressions = state_store.load_issue_regressions();
        let incident_action_reasons = state_store.load_incident_action_reasons();
        let outbox_delivery_meta = state_store.load_outbox_delivery_meta();
        let mut gitlab_org_configs = state_store.load_gitlab_org_configs();
        let gitlab_entity_links = state_store.load_gitlab_entity_links();
        let incident_external_events = state_store.load_incident_external_events();
        let event_webhook_meta = state_store.load_event_webhook_meta();
        let event_deliveries = state_store.load_event_deliveries();
        let job_definition_meta = state_store.load_job_definition_meta();
        let job_observers = state_store.load_job_observers();
        let job_attempt_corrections = state_store.load_job_attempt_corrections();
        let job_corrections = state_store.load_job_corrections();
        let job_schedule_evidence = state_store.load_job_schedule_evidence();
        let mut notification_policies = state_store.load_notification_policies();
        let destination_commands = state_store.load_destination_commands();
        {
            let ctl = control.lock().unwrap_or_else(PoisonError::into_inner);
            for (k, v) in ctl.state().instances().iter() {
                if let Some(rest) = k.strip_prefix("p5/notify-policy/")
                    && let Some((org_s, proj_s)) = rest.split_once('/')
                    && let (Ok(org_id), Ok(proj_id)) = (org_s.parse::<Id>(), proj_s.parse::<Id>())
                    && !notification_policies.contains_key(&(org_id, proj_id))
                    && let Ok(cfg) = serde_json::from_slice::<NotificationPolicyConfig>(&v.value)
                {
                    notification_policies.insert(
                        (org_id, proj_id),
                        StoredNotificationPolicy {
                            config: cfg,
                            revision: 1,
                            notification_revision: 2,
                            ..Default::default()
                        },
                    );
                }
            }
        }

        let sealed = state_store.load_sealed_secrets()?;
        let mut destination_secrets = BTreeMap::new();
        for (k, sec) in sealed.destination_secrets {
            if let Some((org_s, dst_s)) = k.split_once(':')
                && let (Ok(org_id), Ok(dst_id)) = (org_s.parse::<Id>(), dst_s.parse::<Id>())
            {
                destination_secrets
                    .insert((org_id, dst_id), DestinationSecretRecord { secret: sec });
            }
        }
        let mut webhook_secrets = BTreeMap::new();
        for (k, sec) in sealed.webhook_secrets {
            let parts: Vec<&str> = k.split(':').collect();
            if parts.len() == 3
                && let (Ok(org_id), Ok(proj_id), Ok(wh_id)) = (
                    parts[0].parse::<Id>(),
                    parts[1].parse::<Id>(),
                    parts[2].parse::<Id>(),
                )
            {
                webhook_secrets.insert((org_id, proj_id, wh_id), sec);
            }
        }
        for (k, tok) in sealed.gitlab_tokens {
            if let Some((org_s, proj_s)) = k.split_once(':')
                && let (Ok(org_id), Ok(proj_id)) = (org_s.parse::<Id>(), proj_s.parse::<Id>())
                && let Some(cfg) = gitlab_configs.get_mut(&(org_id, proj_id))
            {
                cfg.token_secret = Some(tok);
                cfg.has_token = true;
            }
        }
        for (k, tok) in sealed.gitlab_org_tokens {
            if let Ok(org_id) = k.parse::<Id>()
                && let Some(cfg) = gitlab_org_configs.get_mut(&org_id)
            {
                cfg.token_secret = Some(tok);
                cfg.has_token = true;
            }
        }
        let mut previous_webhook_secrets = BTreeMap::new();
        for (k, (sec, until)) in sealed.previous_webhook_secrets {
            if let Some((org_s, wh_s)) = k.split_once(':')
                && let (Ok(org_id), Ok(wh_id)) = (org_s.parse::<Id>(), wh_s.parse::<Id>())
            {
                previous_webhook_secrets.insert((org_id, wh_id), (sec, until));
            }
        }

        Ok(Arc::new(Self {
            state_store,
            blobs,
            artifacts_control,
            artifacts_authorizer,
            artifacts,
            symbolicator,
            symbolicate_bin,
            symbolicate_cgroup_root,
            replay_control: Arc::new(replay_control),
            exports: Mutex::new(exports),
            export_id_aliases: Mutex::new(BTreeMap::new()),
            incident_book: Mutex::new(incident_book),
            incident_action_reasons: Mutex::new(incident_action_reasons),
            issue_book: Mutex::new(issue_book),
            issue_regressions: Mutex::new(issue_regressions),
            occurrence_releases: Mutex::new(BTreeMap::new()),
            job_book: Mutex::new(job_book),
            job_definitions: Mutex::new(job_definitions),
            job_definition_meta: Mutex::new(job_definition_meta),
            job_observers: Mutex::new(job_observers),
            job_attempt_corrections: Mutex::new(job_attempt_corrections),
            job_project_max_event_ns: Mutex::new(BTreeMap::new()),
            job_corrections: Mutex::new(job_corrections),
            job_schedule_evidence: Mutex::new(job_schedule_evidence),
            notification_policies: Mutex::new(notification_policies),
            destination_commands: Mutex::new(destination_commands),
            destination_secrets: Mutex::new(destination_secrets),
            outbox_delivery_meta: Mutex::new(outbox_delivery_meta),
            webhook_secrets: Mutex::new(webhook_secrets),
            previous_webhook_secrets: Mutex::new(previous_webhook_secrets),
            event_webhook_meta: Mutex::new(event_webhook_meta),
            event_deliveries: Mutex::new(event_deliveries),
            gitlab_configs: Mutex::new(gitlab_configs),
            gitlab_org_configs: Mutex::new(gitlab_org_configs),
            gitlab_entity_links: Mutex::new(gitlab_entity_links),
            incident_external_events: Mutex::new(incident_external_events),
            outbox_handle: Mutex::new(None),
        }))
    }

    /// Persists all write-only secrets (`destination_secrets`, `webhook_secrets`, GitLab tokens)
    /// into the AEAD-encrypted `secrets.sealed.spb1` file on disk.
    pub fn persist_sealed_secrets(&self) {
        let mut sealed = SealedPhase5Secrets::default();
        {
            let ds = self
                .destination_secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for ((org, dst), rec) in ds.iter() {
                sealed
                    .destination_secrets
                    .insert(format!("{org}:{dst}"), rec.secret.clone());
            }
        }
        {
            let ws = self
                .webhook_secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for ((org, proj, wh), sec) in ws.iter() {
                sealed
                    .webhook_secrets
                    .insert(format!("{org}:{proj}:{wh}"), sec.clone());
            }
        }
        {
            let pws = self
                .previous_webhook_secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for ((org, wh), (sec, until)) in pws.iter() {
                sealed
                    .previous_webhook_secrets
                    .insert(format!("{org}:{wh}"), (sec.clone(), *until));
            }
        }
        {
            let gl = self
                .gitlab_configs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for ((org, proj), cfg) in gl.iter() {
                if let Some(ref tok) = cfg.token_secret {
                    sealed
                        .gitlab_tokens
                        .insert(format!("{org}:{proj}"), tok.clone());
                }
            }
        }
        {
            let gl = self
                .gitlab_org_configs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (org, cfg) in gl.iter() {
                if let Some(ref tok) = cfg.token_secret {
                    sealed
                        .gitlab_org_tokens
                        .insert(org.to_string(), tok.clone());
                }
            }
        }
        let _ = self.state_store.save_sealed_secrets(&sealed);
    }

    /// Rebuilds the in-memory [`ReleaseGraph`] for `(org, project)` from durable
    /// `ControlState::workflow()` releases and deploys.
    pub fn release_graph_for(&self, ctl: &ControlDomain<D>, org: Id, project: Id) -> ReleaseGraph {
        let wf = ctl.state().workflow();
        let mut graph = ReleaseGraph::new();
        for rec in wf.releases().values() {
            if rec.org != org || rec.project != project {
                continue;
            }
            let deploys: Vec<DeployRecord> = wf
                .deploys()
                .values()
                .filter(|d| d.org == org && d.project == project && d.release_id == rec.release_id)
                .map(|d| DeployRecord {
                    deploy_id: d.deploy_id.to_string(),
                    service: String::new(),
                    environment: d.environment.clone(),
                    deployed_at_ns: d.deployed_at_ns,
                    actor: d.actor.to_string(),
                })
                .collect();
            graph.insert(
                rec.release_id.to_string(),
                ReleaseRecord {
                    id: rec.release_id.to_string(),
                    org_id: org.to_string(),
                    project_id: project.to_string(),
                    version: rec.version_label.clone(),
                    parents: rec.parent_releases.iter().map(Id::to_string).collect(),
                    built_at_ns: rec.created_at_ns,
                    deploy_timestamps_ns: deploys,
                },
            );
        }
        graph
    }
}

/// Hydrates in-memory Phase 5 reducer books and replay index from durable `ControlDomain`
/// and `Phase5StateStore`.
#[allow(clippy::type_complexity)]
fn hydrate_from_control<D>(
    control: &Arc<Mutex<ControlDomain<D>>>,
    state_store: &Phase5StateStore,
) -> (
    ProjectIncidentBook,
    IssueBook,
    JobBook,
    BTreeMap<(Id, Id, Id), JobDefinition>,
    MemoryReplayControl,
    BTreeMap<(Id, Id), GitLabProjectConfig>,
)
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let mut incident_book = ProjectIncidentBook::new();
    let mut issue_book = IssueBook::new();
    let mut job_book = JobBook::new();
    let mut job_definitions: BTreeMap<(Id, Id, Id), JobDefinition> = BTreeMap::new();
    let replay_control = MemoryReplayControl::new();
    let mut gitlab_configs: BTreeMap<(Id, Id), GitLabProjectConfig> = BTreeMap::new();

    // 1. Hydrate Incidents (first from durable Phase5StateStore full timelines, then control instances/ledger).
    for state in state_store.load_incidents() {
        let _ = incident_book.put_incident(state);
    }

    let ctl = control.lock().unwrap_or_else(PoisonError::into_inner);
    let wf = ctl.state().workflow();

    for (k, v) in ctl.state().instances().iter() {
        if k.starts_with("p5/incident/")
            && let Ok(state) = serde_json::from_slice::<IncidentState>(&v.value)
            && incident_book
                .get_incident(&state.org_id, &state.project_id, &state.id)
                .is_none()
        {
            let _ = incident_book.put_incident(state);
        }
    }
    for rec in wf.incidents().values() {
        let org_s = rec.org.to_string();
        let proj_s = rec.project.to_string();
        let inc_s = rec.incident_id.to_string();
        if incident_book
            .get_incident(&org_s, &proj_s, &inc_s)
            .is_some()
        {
            continue;
        }
        let human_status = match rec.status {
            IncidentStatus::Open => HumanStatus::Open,
            IncidentStatus::Acknowledged => HumanStatus::Acknowledged,
            IncidentStatus::Resolved => HumanStatus::Resolved,
            IncidentStatus::Retired => HumanStatus::Retired,
        };
        let severity = match rec.severity {
            3.. => ImpactSeverity::Critical,
            2 => ImpactSeverity::Major,
            _ => ImpactSeverity::Minor,
        };
        let ver = rec.version.max(1);
        let synth_action = IncidentAction {
            command_id: format!("hydrated-{inc_s}"),
            expected_version: 0,
            target: IncidentTarget {
                org_id: org_s.clone(),
                project_id: proj_s.clone(),
                incident_id: inc_s.clone(),
            },
            actor: "system".to_owned(),
            origin: ActionOrigin::System,
            kind: IncidentActionKind::Open {
                impact: ImpactSnapshot {
                    condition_id: rec
                        .source_rule_id
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| inc_s.clone()),
                    episode_id: inc_s.clone(),
                    severity,
                    condition_state: if rec.status == IncidentStatus::Resolved
                        || rec.status == IncidentStatus::Retired
                    {
                        ConditionState::Recovered
                    } else {
                        ConditionState::Firing
                    },
                    freshness: if rec.condition_fresh {
                        ConditionFreshness::Fresh
                    } else {
                        ConditionFreshness::Unknown
                    },
                    source_epoch: 1,
                    source_seq: 1,
                },
                title: Some(rec.title.clone()),
            },
        };
        let timeline = (1..=ver)
            .map(|v| TimelineEntry {
                version: v,
                at_ns: rec.updated_at_ns.max(1),
                action: synth_action.clone(),
            })
            .collect();
        let state = IncidentState {
            id: inc_s,
            org_id: org_s,
            project_id: proj_s,
            version: ver,
            human_status,
            condition_state: if rec.status == IncidentStatus::Resolved
                || rec.status == IncidentStatus::Retired
            {
                ConditionState::Recovered
            } else {
                ConditionState::Firing
            },
            freshness: if rec.condition_fresh {
                ConditionFreshness::Fresh
            } else {
                ConditionFreshness::Unknown
            },
            severity,
            impact_revision: rec.impact_revision.max(1),
            ack_revision: rec.ack_revision,
            title: rec.title.clone(),
            timeline,
            ..IncidentState::default()
        };
        let _ = incident_book.put_incident(state);
    }

    // 2. Hydrate Issues (first from durable Phase5StateStore, then control instances/ledger).
    for issue in state_store.load_issues() {
        let _ = issue_book.put(&issue);
    }
    for (k, v) in ctl.state().instances().iter() {
        if k.starts_with("p5/issue/")
            && let Ok(issue) = serde_json::from_slice::<Issue>(&v.value)
            && issue_book
                .get(&issue.org_id, &issue.project_id, &issue.id)
                .ok()
                .flatten()
                .is_none()
        {
            let _ = issue_book.put(&issue);
        }
    }
    for rec in wf.issue_groups().values() {
        let org_s = rec.org.to_string();
        let proj_s = rec.project.to_string();
        let gid_s = rec.group_id.to_string();
        if issue_book
            .get(&org_s, &proj_s, &gid_s)
            .ok()
            .flatten()
            .is_some()
        {
            continue;
        }
        let workflow = match rec.status {
            IssueStatus::Open => IssueWorkflow::Open,
            IssueStatus::Resolved => IssueWorkflow::Resolved,
            IssueStatus::Ignored | IssueStatus::Archived => IssueWorkflow::Ignored,
        };
        let issue = Issue {
            id: gid_s,
            org_id: org_s,
            project_id: proj_s,
            grouping_version: u16::try_from(rec.grouping_version).unwrap_or(GROUPING_VERSION_V1),
            fingerprint: rec.fingerprint,
            exception_class: rec.title.clone(),
            workflow,
            version: rec.version.max(1),
            owner: rec.owner.map(|o| o.to_string()),
            first_seen_ns: rec.first_seen_ns.max(1),
            last_seen_ns: rec.last_seen_ns.max(1),
            observed_releases: rec
                .resolved_in_release
                .map(|r| vec![r.to_string()])
                .unwrap_or_default(),
            resolution_time_ns: if workflow == IssueWorkflow::Resolved {
                Some(rec.last_seen_ns.max(1))
            } else {
                None
            },
            resolution_frontier: rec
                .resolved_in_release
                .map(|r| vec![r.to_string()])
                .unwrap_or_default(),
            fixed_descendants: Vec::new(),
            seen_occurrences: Vec::new(),
            gaps: Vec::new(),
            commands: Vec::new(),
            migrations: Vec::new(),
            last_regression: None,
        };
        let _ = issue_book.put(&issue);
    }

    // 3. Hydrate Job definitions, runs, and attempts.
    for def in wf.job_defs().values() {
        let overlap = match def.overlap_policy {
            sp_control::workflow_ledger::JobOverlapPolicy::Allow => OverlapPolicy::Allow,
            sp_control::workflow_ledger::JobOverlapPolicy::Forbid => OverlapPolicy::Skip,
            sp_control::workflow_ledger::JobOverlapPolicy::Replace => OverlapPolicy::Replace,
        };
        let jd = JobDefinition {
            job_id: def.job_id.to_string(),
            org_id: def.org.to_string(),
            project_id: def.project.to_string(),
            name: def.name.clone(),
            zone: def.timezone.clone(),
            overlap,
            dst_gap: sp_workflow::jobs::DstGapPolicy::ShiftForward,
            dst_fold: sp_workflow::jobs::DstFoldPolicy::First,
            grace_ns: def.grace_ns.max(1),
            cancellation: sp_workflow::jobs::CancellationPolicy::MarkCancelled,
        };
        job_definitions.insert((def.org, def.project, def.job_id), jd);
        let st = JobState::new(&def.job_id.to_string());
        let _ = job_book.put(&def.org.to_string(), &def.project.to_string(), &st);
    }
    for run in wf.job_runs().values() {
        let org_s = run.org.to_string();
        let proj_s = run.project.to_string();
        let job_s = run.job_id.to_string();
        let mut st = job_book
            .get(&org_s, &proj_s, &job_s)
            .ok()
            .flatten()
            .unwrap_or_else(|| JobState::new(&job_s));
        let mut attempt_ids = Vec::new();
        let mut failed_count = 0usize;
        for a in wf.job_attempts().values().filter(|a| {
            a.org == run.org
                && a.project == run.project
                && a.job_id == run.job_id
                && a.run_id == run.run_id
        }) {
            let state = match a.state {
                JobAttemptState::Pending | JobAttemptState::Running => AttemptState::Started,
                JobAttemptState::Succeeded => AttemptState::Succeeded,
                JobAttemptState::Failed | JobAttemptState::TimedOut => AttemptState::Failed,
                JobAttemptState::Cancelled => AttemptState::Cancelled,
            };
            if state == AttemptState::Failed {
                failed_count += 1;
            }
            let aid = a.attempt_id.to_string();
            attempt_ids.push(aid.clone());
            st.attempts.insert(
                aid.clone(),
                Attempt {
                    id: aid,
                    run_id: run.run_id.to_string(),
                    ordinal: a.attempt_no.max(1),
                    observed_ns: a.started_at_ns.max(1),
                    started: true,
                    terminal: if state.is_terminal() {
                        Some(TerminalOutcome {
                            state,
                            at_ns: a.finished_at_ns.max(a.started_at_ns.max(1)),
                        })
                    } else {
                        None
                    },
                    cause_trace: None,
                    cause_error: None,
                    events: Vec::new(),
                },
            );
        }
        let status = match run.state {
            JobRunState::Scheduled | JobRunState::Running => RunStatus::Running,
            JobRunState::Succeeded => {
                if failed_count > 0 {
                    RunStatus::Recovered
                } else {
                    RunStatus::Succeeded
                }
            }
            JobRunState::Failed | JobRunState::TimedOut | JobRunState::Missed => RunStatus::Failed,
            JobRunState::Cancelled => RunStatus::Cancelled,
        };
        let sk = ScheduleKey {
            utc_instant_ns: run.scheduled_at_ns,
            zone: run.schedule_zone.clone(),
            fold: run.schedule_fold,
        };
        let final_attempt = attempt_ids.last().cloned().unwrap_or_default();
        st.runs.insert(
            run.run_id.to_string(),
            JobRun {
                id: run.run_id.to_string(),
                schedule_key: sk.to_wire(),
                scheduled_at_ns: Some(run.scheduled_at_ns),
                started_ns: run.scheduled_at_ns.max(1),
                attempts: attempt_ids,
                final_attempt,
                status,
                recovered: status == RunStatus::Recovered,
                failed_attempt_count: failed_count,
            },
        );
        st.historical_failures += failed_count as u64;
        let _ = job_book.put(&org_s, &proj_s, &st);
    }

    // 4. Hydrate GitLab project configs stored in control instances (`cfg/gitlab/<org>/<project>`).
    for (k, v) in ctl.state().instances().iter() {
        if let Some(rest) = k.strip_prefix("cfg/gitlab/")
            && let Some((org_s, proj_s)) = rest.split_once('/')
            && let (Ok(org_id), Ok(proj_id)) = (org_s.parse::<Id>(), proj_s.parse::<Id>())
            && let Ok(cfg) = serde_json::from_slice::<GitLabProjectConfig>(&v.value)
            && (cfg.enabled || !cfg.base_url.is_empty())
        {
            gitlab_configs.insert((org_id, proj_id), cfg);
        }
    }

    // 5. Sync replay delete generations from control state.
    replay_control.with_state_mut(|st| {
        for &org_id in ctl.state().registry().orgs().keys() {
            let dgen = state_delete_generation(ctl.state(), org_id);
            st.delete_generations.insert(org_id, dgen);
        }
    });

    (
        incident_book,
        issue_book,
        job_book,
        job_definitions,
        replay_control,
        gitlab_configs,
    )
}

/// Maps a [`WorkflowError`] to the canonical [`HttpFault`], preserving `current_version` on
/// optimistic concurrency 409 conflicts (`web/src/api/client.ts`).
pub fn workflow_err_to_http(err: WorkflowError) -> HttpFault {
    match err {
        WorkflowError::Invalid(_) => HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        WorkflowError::Forbidden(_) => HttpFault::from(Cause::Forbidden),
        WorkflowError::NotFound(_) => HttpFault::from(Cause::NotFound),
        WorkflowError::Conflict {
            reason,
            current_version: Some(v),
        } => HttpFault::VersionConflict {
            detail: reason,
            current_version: v,
        },
        WorkflowError::Conflict { .. } | WorkflowError::Stale(_) => {
            HttpFault::from(Cause::Conflict)
        }
        WorkflowError::Quota(_) => HttpFault::from(Cause::QuotaExceeded),
        WorkflowError::Corrupt(_) => HttpFault::from(Cause::Corrupt),
        WorkflowError::Unavailable(_) => HttpFault::from(Cause::NoLeader),
    }
}

/// Decodes a stored non-metric [`ScannedRow`] back into a typed [`WireRecord`] by wrapping its
/// canonical JSON `Payload::Body` in a 1-record [`WireBatch`] envelope.
pub fn decode_scanned_wire_record(row: &ScannedRow) -> Option<WireRecord> {
    decode_record_payload_body(row.project, row.batch, &row.record)
}

/// Decodes a normalized [`Record`]'s `Payload::Body` back into a typed [`WireRecord`].
pub fn decode_record_payload_body(project: Id, batch_id: Id, rec: &Record) -> Option<WireRecord> {
    let Payload::Body(bytes) = &rec.payload else {
        return None;
    };
    decode_body_bytes(project, batch_id, bytes)
}

/// Decodes raw stored `Payload::Body` bytes back into a typed [`WireRecord`].
pub fn decode_body_bytes(project: Id, batch_id: Id, bytes: &[u8]) -> Option<WireRecord> {
    let rec_json = std::str::from_utf8(bytes).ok()?;
    let envelope = format!(
        r#"{{"version":1,"project":"{project}","source":"{project}","producer":"{project}","id":"{batch_id}","policy_revision":"1","route_slot":0,"records":[{rec_json}]}}"#
    );
    WireBatch::decode_json(envelope.as_bytes())
        .ok()
        .and_then(|b| b.records.into_iter().next())
}

/// Deterministically derives an [`Id`] from a SHA-256 digest (guaranteed non-zero).
pub fn id_from_hash(digest: &[u8; 32]) -> Id {
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    if raw == [0u8; 16] {
        raw[15] = 1;
    }
    Id::from_bytes(raw).expect("nonzero id")
}

/// Derives canonical issue ID (`soundpost.issue.v1 || org || project || u16be(version) || fp`).
pub fn derive_issue_id(org: Id, project: Id, grouping_version: u16, fingerprint: &[u8; 32]) -> Id {
    let mut buf = Vec::with_capacity(18 + 16 + 16 + 2 + 32);
    buf.extend_from_slice(b"soundpost.issue.v1");
    buf.extend_from_slice(org.as_bytes());
    buf.extend_from_slice(project.as_bytes());
    buf.extend_from_slice(&grouping_version.to_be_bytes());
    buf.extend_from_slice(fingerprint);
    id_from_hash(&sp_model::sha256(&buf))
}

/// Deterministically derives an incident/command/condition/episode ID for an issue episode.
pub fn derive_episode_id(kind: &str, org: Id, project: Id, entity: Id, ordinal: u32) -> Id {
    let mut buf = Vec::with_capacity(24 + kind.len() + 16 + 16 + 16 + 4);
    buf.extend_from_slice(b"soundpost.episode.v1:");
    buf.extend_from_slice(kind.as_bytes());
    buf.push(0);
    buf.extend_from_slice(org.as_bytes());
    buf.extend_from_slice(project.as_bytes());
    buf.extend_from_slice(entity.as_bytes());
    buf.extend_from_slice(&ordinal.to_be_bytes());
    id_from_hash(&sp_model::sha256(&buf))
}

/// Post-commit indexing hook invoked after a batch commits durably in `AppIngestBackend::admit_draft`:
/// - Indexes `Signal::ReplayChunk` checkpoints in `ControlDomain` + `MemoryReplayControl` (`P-replay-4`).
/// - Groups `Signal::Error` occurrences via `fingerprint_v1` (`D9-4`) into `IssueBook` + `ControlDomain`.
/// - Indexes `Signal::JobAttempt` runs/attempts in `JobBook` + `ControlDomain`.
pub fn post_commit_index_records<D>(
    core: &AppCore<D>,
    org: Id,
    project: Id,
    batch_id: Id,
    records: &[Record],
) where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos())
        .unwrap_or(1)
        .max(1);
    for rec in records {
        let Some(wire) = decode_record_payload_body(project, batch_id, rec) else {
            continue;
        };
        match wire.payload {
            WirePayload::ReplayChunk(chunk) => {
                let retain_until_ns =
                    i64::try_from(rec.retain_until_ns).unwrap_or(now_ns + 86_400_000_000_000);
                if chunk.checkpoint_sequence == chunk.sequence
                    && let Ok(hash) = sp_artifacts::replays::chunk_hash(&chunk)
                {
                    core.phase5.replay_control.with_state_mut(|st| {
                        let _ = st.apply_index(
                            org,
                            project,
                            &chunk,
                            hash,
                            retain_until_ns,
                            now_ns,
                            true,
                        );
                    });
                    let next_seq = {
                        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
                        ctl.state()
                            .workflow()
                            .replay_index_header(org, project, chunk.replay_id)
                            .map_or(0, |h| h.checkpoint_count)
                    };
                    let _ = core.commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::AppendReplayCheckpoint {
                            org,
                            project,
                            replay_id: chunk.replay_id,
                            seq: next_seq,
                            timestamp_ns: chunk.clock.wall_ns,
                            chunk_id: wire.id,
                            chunk_digest: hash,
                            retention_deadline_ns: retain_until_ns,
                        },
                    );
                }
            }
            WirePayload::Error(err) => {
                let frames: Vec<GroupingFrame> = err
                    .frames
                    .iter()
                    .map(|f| GroupingFrame {
                        in_app: f.in_app,
                        module: f.module_id.clone(),
                        artifact: f.artifact_id.clone(),
                        function: f.function.clone(),
                    })
                    .collect();
                let occ = GroupingOccurrence {
                    exception_class: err.exception_class.clone(),
                    mechanism: err.mechanism.clone(),
                    template: err.template_id.clone(),
                    error_code: err.code.clone(),
                    frames,
                    raw_message_ignored: None,
                };
                if let Ok(fp) = fingerprint_v1(GROUPING_VERSION_V1, org, project, &occ) {
                    let group_id = derive_issue_id(org, project, GROUPING_VERSION_V1, &fp);
                    let org_s = org.to_string();
                    let proj_s = project.to_string();
                    let gid_s = group_id.to_string();
                    let rel_graph = {
                        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
                        core.phase5.release_graph_for(&ctl, org, project)
                    };
                    let rel_id_opt = err.release_id.map(|r| r.to_string());
                    core.phase5
                        .occurrence_releases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(
                            (org, project, err.occurrence_id.to_string()),
                            rel_id_opt.clone(),
                        );
                    let ancestry = if rel_id_opt
                        .as_deref()
                        .is_some_and(|r| rel_graph.contains_key(r))
                    {
                        AncestryStatus::Known
                    } else {
                        AncestryStatus::Unknown
                    };
                    let evidence = IssueEvidence {
                        occurrence_id: err.occurrence_id.to_string(),
                        event_time_ns: wire.observed_at_ns.max(1),
                        release_id: rel_id_opt,
                        ancestry,
                        error_code: err.code.clone(),
                    };
                    let updated_issue = {
                        let mut book = core
                            .phase5
                            .issue_book
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        let existing_opt = book.get(&org_s, &proj_s, &gid_s).ok().flatten();
                        let is_new_issue = existing_opt.is_none();
                        let cur = match existing_opt {
                            Some(existing) => existing,
                            None => match Issue::new(
                                group_id,
                                org,
                                project,
                                GROUPING_VERSION_V1,
                                fp,
                                &err.exception_class,
                                wire.observed_at_ns.max(1),
                            ) {
                                Ok(i) => i,
                                Err(_) => continue,
                            },
                        };
                        let was_resolved = cur.workflow == IssueWorkflow::Resolved;
                        let was_new_occ = !cur
                            .seen_occurrences
                            .iter()
                            .any(|id| id == &evidence.occurrence_id);
                        let res_time_ns = cur.resolution_time_ns.unwrap_or(0);
                        if let Ok((next, dec)) = ingest_issue_evidence(&cur, &evidence, &rel_graph)
                        {
                            let _ = book.put(&next);
                            let reg_rec = if was_resolved && was_new_occ {
                                Some(RegressionExplanationRecord {
                                    issue: gid_s.clone(),
                                    occurrence: evidence.occurrence_id.clone(),
                                    evidence_release: evidence.release_id.clone(),
                                    event_time_ns: evidence.event_time_ns,
                                    resolution_time_ns: res_time_ns,
                                    window_ns: 0,
                                    eligible: dec.eligible,
                                    ancestry_known: dec.ancestry_known,
                                    reopened: next.workflow == IssueWorkflow::Open,
                                    reason: dec.reason,
                                    frontier: dec.frontier,
                                    threshold: 1,
                                    qualifying: u32::from(dec.eligible),
                                })
                            } else {
                                None
                            };
                            Some((next, reg_rec, is_new_issue))
                        } else {
                            None
                        }
                    };
                    if let Some((issue, reg_rec, is_new_issue)) = updated_issue {
                        let regressed_reopened = reg_rec.as_ref().is_some_and(|r| r.reopened);
                        if let Some(rec) = reg_rec {
                            let all_regs = {
                                let mut map = core
                                    .phase5
                                    .issue_regressions
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                let vec = map.entry((org, project, group_id)).or_default();
                                vec.push(rec);
                                vec.clone()
                            };
                            let _ = core
                                .phase5
                                .state_store
                                .save_issue_regressions(org, project, group_id, &all_regs);
                        }
                        let _ = core
                            .phase5
                            .state_store
                            .save_issue(org, project, group_id, &issue);
                        let _ = core.commit_control_command(
                            CommandScope::OrgScoped { org },
                            Precondition::None,
                            Body::UpsertIssueGroup {
                                org,
                                project,
                                group_id,
                                fingerprint: fp,
                                grouping_version: u32::from(GROUPING_VERSION_V1),
                                status: match issue.workflow {
                                    IssueWorkflow::Open => IssueStatus::Open,
                                    IssueWorkflow::Resolved => IssueStatus::Resolved,
                                    IssueWorkflow::Ignored => IssueStatus::Ignored,
                                },
                                owner: issue.owner.as_deref().and_then(|o| o.parse().ok()),
                                title: err.exception_class.clone(),
                                seen_at_ns: wire.observed_at_ns.max(1),
                                add_occurrences: 1,
                                resolved_in_release: issue
                                    .resolution_frontier
                                    .first()
                                    .and_then(|r| r.parse().ok()),
                            },
                        );
                        if is_new_issue {
                            enqueue_event_for_org(
                                core,
                                org,
                                project,
                                "issue.new",
                                "issue",
                                group_id,
                                None,
                            );
                        } else if regressed_reopened {
                            enqueue_event_for_org(
                                core,
                                org,
                                project,
                                "issue.regressed",
                                "issue",
                                group_id,
                                None,
                            );
                        }
                        // Phase 5 IncidentProducer: open one system-origin incident per open
                        // issue episode (`internal/appcore/producers_issues.go`).
                        if issue.workflow == IssueWorkflow::Open {
                            let ordinal: u32 = 1 + core
                                .phase5
                                .issue_regressions
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get(&(org, project, group_id))
                                .map_or(0, |list| {
                                    list.iter().filter(|r| r.reopened).count() as u32
                                });
                            let inc_id =
                                derive_episode_id("incident", org, project, group_id, ordinal);
                            let inc_id_s = inc_id.to_string();
                            let sev = if err.fatal {
                                ImpactSeverity::Critical
                            } else if !err.handled {
                                ImpactSeverity::Major
                            } else {
                                ImpactSeverity::Minor
                            };
                            let opened_state = {
                                let mut ib = core
                                    .phase5
                                    .incident_book
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if ib.get_incident(&org_s, &proj_s, &inc_id_s).is_none() {
                                    let cmd_id = derive_episode_id(
                                        "command", org, project, group_id, ordinal,
                                    );
                                    let cond_id =
                                        derive_episode_id("condition", org, project, group_id, 0);
                                    let ep_id = derive_episode_id(
                                        "episode", org, project, group_id, ordinal,
                                    );
                                    let sys_actor = derive_episode_id(
                                        "system_actor",
                                        org,
                                        project,
                                        group_id,
                                        0,
                                    );
                                    let act = IncidentAction {
                                        command_id: cmd_id.to_string(),
                                        expected_version: 0,
                                        actor: sys_actor.to_string(),
                                        origin: ActionOrigin::System,
                                        target: IncidentTarget {
                                            org_id: org_s.clone(),
                                            project_id: proj_s.clone(),
                                            incident_id: inc_id_s.clone(),
                                        },
                                        kind: IncidentActionKind::Open {
                                            title: None,
                                            impact: ImpactSnapshot {
                                                condition_id: cond_id.to_string(),
                                                episode_id: ep_id.to_string(),
                                                severity: sev,
                                                condition_state: ConditionState::Firing,
                                                freshness: ConditionFreshness::Fresh,
                                                source_epoch: 1,
                                                source_seq: 1,
                                            },
                                        },
                                    };
                                    let empty = IncidentState::default();
                                    if let Ok((next_inc, _)) =
                                        apply_incident_action(&empty, act, now_ns)
                                    {
                                        let _ = ib.put_incident(next_inc.clone());
                                        Some(next_inc)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(inc_state) = opened_state {
                                let _ = core
                                    .phase5
                                    .state_store
                                    .save_incident(org, project, inc_id, &inc_state);
                                let enabled_dests: Vec<Id> = {
                                    let ctl =
                                        core.control.lock().unwrap_or_else(PoisonError::into_inner);
                                    ctl.state()
                                        .workflow()
                                        .notification_destinations()
                                        .values()
                                        .filter(|d| d.org == org && d.enabled)
                                        .map(|d| d.dest_id)
                                        .collect()
                                };
                                let outbox_specs: Vec<OutboxIntentSpec> = enabled_dests
                                    .into_iter()
                                    .map(|dest_id| {
                                        let db = dest_id.as_bytes();
                                        let d_ord =
                                            u32::from_be_bytes([db[0], db[1], db[2], db[3]]);
                                        let delivery_id = derive_episode_id(
                                            "delivery", org, project, inc_id, d_ord,
                                        );
                                        let intent_id = derive_episode_id(
                                            "intent", org, project, inc_id, d_ord,
                                        );
                                        core.phase5
                                            .outbox_delivery_meta
                                            .lock()
                                            .unwrap_or_else(PoisonError::into_inner)
                                            .insert(
                                                (org, intent_id),
                                                OutboxDeliveryMeta {
                                                    intent_id,
                                                    delivery_id,
                                                    org,
                                                    project,
                                                    incident_id: inc_id,
                                                    kind: "open".to_owned(),
                                                    route: "immediate".to_owned(),
                                                    phase: "pending".to_owned(),
                                                    status: "pending".to_owned(),
                                                    attempts: 0,
                                                    last_outcome: None,
                                                    last_code: None,
                                                    last_at_ns: None,
                                                    eligible_at_ns: now_ns,
                                                },
                                            );
                                        let mut payload = serde_json::to_vec(&serde_json::json!({
                                            "version": 1,
                                            "event": "incident.opened",
                                            "org": org_s,
                                            "project": proj_s,
                                            "incident": inc_id_s,
                                            "severity": match sev {
                                                ImpactSeverity::Critical => "critical",
                                                ImpactSeverity::Major => "major",
                                                ImpactSeverity::Minor => "minor",
                                            },
                                        }))
                                        .unwrap_or_default();
                                        payload.truncate(
                                            sp_control::workflow_ledger::MAX_INTENT_PAYLOAD_BYTES,
                                        );
                                        let payload_digest = sp_model::sha256(&payload);
                                        OutboxIntentSpec {
                                            intent_id,
                                            delivery_id,
                                            kind: OutboxIntentKind::IncidentNotification,
                                            target_id: dest_id,
                                            payload_digest,
                                            payload,
                                        }
                                    })
                                    .collect();
                                let _ = core.phase5.state_store.save_outbox_delivery_meta(
                                    &core
                                        .phase5
                                        .outbox_delivery_meta
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner),
                                );
                                enqueue_event_for_org(
                                    core,
                                    org,
                                    project,
                                    "incident.opened",
                                    "incident",
                                    inc_id,
                                    None,
                                );
                                let first_intent = outbox_specs.first().cloned();
                                let sev_num = match sev {
                                    ImpactSeverity::Critical => 3,
                                    ImpactSeverity::Major => 2,
                                    ImpactSeverity::Minor => 1,
                                };
                                let _ = core.commit_control_command(
                                    CommandScope::OrgScoped { org },
                                    Precondition::None,
                                    Body::UpsertIncident {
                                        org,
                                        project,
                                        incident_id: inc_id,
                                        severity: sev_num,
                                        title: format!("Incident {inc_id_s}"),
                                        source_rule_id: None,
                                        condition_fresh: true,
                                        outbox_intent: first_intent,
                                    },
                                );
                                for extra_spec in outbox_specs.into_iter().skip(1) {
                                    let _ = core.commit_control_command(
                                        CommandScope::OrgScoped { org },
                                        Precondition::None,
                                        Body::TransitionIncident {
                                            org,
                                            project,
                                            incident_id: inc_id,
                                            new_status: IncidentStatus::Open,
                                            severity: sev_num,
                                            condition_fresh: true,
                                            bump_impact: false,
                                            bump_ack: false,
                                            snooze_until_ns: 0,
                                            maintenance_until_ns: 0,
                                            outbox_intent: Some(extra_spec),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            WirePayload::JobAttempt(ja) => {
                let run_state = match ja.state {
                    sp_model::JobAttemptState::Started => JobRunState::Running,
                    sp_model::JobAttemptState::Succeeded => JobRunState::Succeeded,
                    sp_model::JobAttemptState::Failed => JobRunState::Failed,
                    sp_model::JobAttemptState::Cancelled => JobRunState::Cancelled,
                };
                let attempt_state = match ja.state {
                    sp_model::JobAttemptState::Started => JobAttemptState::Running,
                    sp_model::JobAttemptState::Succeeded => JobAttemptState::Succeeded,
                    sp_model::JobAttemptState::Failed => JobAttemptState::Failed,
                    sp_model::JobAttemptState::Cancelled => JobAttemptState::Cancelled,
                };
                let (sched_ns, sched_zone, sched_fold) = ScheduleKey::parse_wire(&ja.schedule_key)
                    .map(|k| (k.utc_instant_ns, k.zone, k.fold))
                    .unwrap_or((ja.observed_at_ns, "UTC".to_owned(), 0));
                let _ = core.commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::UpsertJobRun {
                        org,
                        project,
                        job_id: ja.job_id,
                        run_id: ja.run_id,
                        scheduled_at_ns: sched_ns,
                        schedule_zone: sched_zone,
                        schedule_fold: sched_fold,
                        state: run_state,
                    },
                );
                let _ = core.commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::RecordJobAttempt {
                        org,
                        project,
                        job_id: ja.job_id,
                        run_id: ja.run_id,
                        attempt_id: ja.attempt_id,
                        attempt_no: ja.ordinal.max(1),
                        state: attempt_state,
                        started_at_ns: ja.observed_at_ns,
                        finished_at_ns: ja.terminal_at_ns.unwrap_or(0),
                        exit_code: 0,
                        summary_digest: [0u8; 32],
                    },
                );
                // Mirror into JobBook via pure reducer `reduce_job_event`.
                let org_s = org.to_string();
                let proj_s = project.to_string();
                let job_s = ja.job_id.to_string();
                let state = match ja.state {
                    sp_model::JobAttemptState::Started => AttemptState::Started,
                    sp_model::JobAttemptState::Succeeded => AttemptState::Succeeded,
                    sp_model::JobAttemptState::Failed => AttemptState::Failed,
                    sp_model::JobAttemptState::Cancelled => AttemptState::Cancelled,
                };
                let observed = ja.observed_at_ns.max(1);
                let ev = JobAttemptEvent {
                    job_id: job_s.clone(),
                    run_id: ja.run_id.to_string(),
                    attempt_id: ja.attempt_id.to_string(),
                    schedule_key: ja.schedule_key.clone(),
                    producer_epoch: ja.producer_epoch.to_string(),
                    sequence: ja.producer_sequence,
                    ordinal: ja.ordinal.max(1),
                    observed_ns: observed,
                    state,
                    terminal_ns: ja.terminal_at_ns.map(|t| t.max(observed)),
                    cause_trace: ja.cause_trace_id.map(|id| id.to_string()),
                    cause_error: ja.cause_error_id.map(|id| id.to_string()),
                };
                let mut book = core
                    .phase5
                    .job_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let cur = book
                    .get(&org_s, &proj_s, &job_s)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| JobState::new(&job_s));
                if let Ok((next, _)) = reduce_job_event(&cur, &ev) {
                    let _ = book.put(&org_s, &proj_s, &next);
                    let max_ev_ns = ev.terminal_ns.unwrap_or(ev.observed_ns).max(ev.observed_ns);
                    let mut pmax = core
                        .phase5
                        .job_project_max_event_ns
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let e = pmax.entry((org, project)).or_insert(0);
                    if max_ev_ns > *e {
                        *e = max_ev_ns;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Reconstructs a validated [`sp_auth::service::Credential`] from [`sp_httpapi::CallerIdentity`].
pub fn credential_from_caller<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
) -> Result<sp_auth::service::Credential, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let auth = core.auth.lock().unwrap_or_else(PoisonError::into_inner);
    if caller.is_server_token {
        let token_id = caller
            .session_id
            .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
        let rec = auth
            .store()
            .find_server_token_by_token_id(token_id)
            .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
        auth.reconstruct_server_token_credential(rec.digest, core.clock.as_ref())
            .map_err(HttpFault::from)
    } else {
        let session_id = caller
            .session_id
            .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
        auth.reconstruct_session_credential(session_id, core.clock.as_ref())
            .map_err(HttpFault::from)
    }
}

/// Authorizes a caller for `(org, project, permission)` via `AuthService`, returning `Scope`.
pub fn authorize_caller_scope<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
    org: Id,
    project: Id,
    permission: Permission,
) -> Result<Scope, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let cred = credential_from_caller(core, caller)?;
    let auth = core.auth.lock().unwrap_or_else(PoisonError::into_inner);
    auth.authorize(&cred, org, &[project], permission, core.clock.as_ref())
        .map_err(HttpFault::from)
}

/// Authorizes a caller for `(org, projects, permission)` via `AuthService`, returning `Scope`.
pub fn authorize_caller_multi<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
    org: Id,
    projects: &[Id],
    permission: Permission,
) -> Result<Scope, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    if projects.is_empty() {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let cred = credential_from_caller(core, caller)?;
    let auth = core.auth.lock().unwrap_or_else(PoisonError::into_inner);
    auth.authorize(&cred, org, projects, permission, core.clock.as_ref())
        .map_err(HttpFault::from)
}

/// Resolves all projects in `org` visible to `caller` under `permission`.
pub fn caller_visible_projects<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
    org: Id,
    requested: Option<Id>,
    permission: Permission,
) -> Result<Vec<Id>, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    if let Some(p) = requested {
        let _ = authorize_caller_scope(core, caller, org, p, permission)?;
        return Ok(vec![p]);
    }
    let all_projects: Vec<Id> = {
        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
        ctl.state()
            .registry()
            .projects()
            .values()
            .filter(|p| p.org == org && p.enabled)
            .map(|p| p.project)
            .collect()
    };
    let mut visible = Vec::new();
    for p in all_projects {
        if authorize_caller_scope(core, caller, org, p, permission).is_ok() {
            visible.push(p);
        }
    }
    if visible.is_empty() {
        let is_member = caller.is_instance_admin
            || core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .state()
                .registry()
                .membership(org, caller.principal)
                .is_some_and(|m| m.active);
        if !is_member {
            return Err(HttpFault::from(Cause::NotFound));
        }
    }
    Ok(visible)
}

/// Resolves visible projects in `org` for `caller`, allowing active org admins (and instance
/// admins with browser sessions) to access all valid projects in `org` for incident/issue/queue
/// workflows without requiring a separate `telemetry.read` data grant.
pub fn caller_visible_projects_or_org_admin<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
    org: Id,
    requested: Option<Id>,
    requested_many: &[String],
    permission: Permission,
) -> Result<Vec<Id>, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    if caller_is_org_admin(core, caller, org) {
        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
        let reg = ctl.state().registry();
        if !reg.orgs().get(&org).is_some_and(|o| o.enabled) {
            return Err(HttpFault::from(Cause::NotFound));
        }
        if !requested_many.is_empty() {
            let mut out = Vec::with_capacity(requested_many.len());
            for ps in requested_many {
                let pid = parse_id(ps)?;
                if !reg.projects().get(&(org, pid)).is_some_and(|p| p.enabled) {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                out.push(pid);
            }
            return Ok(out);
        }
        if let Some(pid) = requested {
            if !reg.projects().get(&(org, pid)).is_some_and(|p| p.enabled) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            return Ok(vec![pid]);
        }
        let all: Vec<Id> = reg
            .projects()
            .values()
            .filter(|p| p.org == org && p.enabled)
            .map(|p| p.project)
            .collect();
        return Ok(all);
    }
    if !requested_many.is_empty() {
        let mut out = Vec::with_capacity(requested_many.len());
        for ps in requested_many {
            let pid = parse_id(ps)?;
            let _ = authorize_caller_scope(core, caller, org, pid, permission)?;
            out.push(pid);
        }
        return Ok(out);
    }
    caller_visible_projects(core, caller, org, requested, permission)
}

/// Checks whether `caller` is an active org admin (or instance admin with a browser session).
pub fn caller_is_org_admin<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
    org: Id,
) -> bool
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    if caller.is_instance_admin && !caller.is_server_token {
        return true;
    }
    if caller.is_server_token {
        return false;
    }
    let auth = core.auth.lock().unwrap_or_else(PoisonError::into_inner);
    auth.store()
        .get_org(org)
        .ok()
        .flatten()
        .is_some_and(|o| !o.retired && o.admins.contains(&caller.principal))
}

/// Returns `true` if `caller` is an active, unrevoked `release.write` server token scoped to
/// `(org, project)`.
pub fn caller_has_release_write<D>(
    core: &AppCore<D>,
    caller: &sp_httpapi::CallerIdentity,
    org: Id,
    project: Id,
) -> bool
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    if !caller.is_server_token {
        return false;
    }
    let Some(token_id) = caller.session_id else {
        return false;
    };
    let now_ns = core.clock.now_wall().as_nanos();
    let auth = core.auth.lock().unwrap_or_else(PoisonError::into_inner);
    auth.store()
        .find_server_token_by_token_id(token_id)
        .is_some_and(|rec| {
            rec.release_write
                && !rec.revoked
                && rec.expires_at.as_nanos() > now_ns
                && rec.org == org
                && rec.projects.contains(&project)
        })
}

/// Parses a canonical 32-hex [`Id`].
pub fn parse_id(raw: &str) -> Result<Id, HttpFault> {
    raw.parse()
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Id)))
}

/// Enqueues durable identifiers-only event webhook deliveries for all enabled endpoints of `org`
/// subscribing to `event` (or for `only_endpoint` when `event == "test.ping"`).
pub fn enqueue_event_for_org<D>(
    core: &AppCore<D>,
    org: Id,
    project: Id,
    event: &str,
    entity_kind: &str,
    entity_id: Id,
    only_endpoint: Option<Id>,
) where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let targets: Vec<Id> = {
        let meta = core
            .phase5
            .event_webhook_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        meta.values()
            .filter(|ep| {
                ep.org == org
                    && ep.enabled
                    && match only_endpoint {
                        Some(want) => ep.id == want,
                        None => ep.events.iter().any(|ev| ev == event),
                    }
            })
            .map(|ep| ep.id)
            .collect()
    };
    if targets.is_empty() {
        return;
    }
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(1);
    let org_s = org.to_string();
    let proj_s = project.to_string();
    let ent_s = entity_id.to_string();
    let origin = std::env::var("SOUNDPOST_TEST_ORIGIN")
        .ok()
        .filter(|s| s.starts_with("https://"))
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| "https://soundpost.local".to_owned());
    let link = match entity_kind {
        "incident" => format!(
            "{origin}/#view=incidents&org={org_s}&projects={proj_s}&incident={proj_s}:{ent_s}"
        ),
        "issue" => {
            format!("{origin}/#view=issues&org={org_s}&projects={proj_s}&target={proj_s}:{ent_s}")
        }
        "release" => {
            format!("{origin}/#view=releases&org={org_s}&projects={proj_s}&release={ent_s}")
        }
        _ => format!("{origin}/#view=events&org={org_s}&projects={proj_s}"),
    };
    let mut deliveries = core
        .phase5
        .event_deliveries
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for ep_id in targets {
        let delivery_id = crate::crypto::OsRng.random_id();
        let mut body = serde_json::json!({
            "version": 1,
            "event": event,
            "delivery_id": delivery_id.to_string(),
            "occurred_at": sp_model::format_canonical_i64(now_ns),
            "org": org_s,
            "project": proj_s,
            "url": link,
        });
        match entity_kind {
            "incident" => {
                body["incident"] = serde_json::Value::String(ent_s.clone());
            }
            "issue" => {
                body["issue"] = serde_json::Value::String(ent_s.clone());
            }
            "release" => {
                body["release"] = serde_json::Value::String(ent_s.clone());
            }
            _ => {
                body["endpoint"] = serde_json::Value::String(ep_id.to_string());
            }
        }
        let payload = serde_json::to_vec(&body).unwrap_or_default();
        deliveries.insert(
            (org, delivery_id),
            StoredEventDelivery {
                id: delivery_id,
                org,
                project,
                endpoint_id: ep_id,
                event: event.to_owned(),
                entity_kind: entity_kind.to_owned(),
                entity_id,
                payload,
                phase: "pending".to_owned(),
                status: "pending".to_owned(),
                code: None,
                attempts: 0,
                uncertain: false,
                possible_duplicate: false,
                last_outcome: None,
                last_code: None,
                last_at_ns: None,
                next_at_ns: Some(now_ns),
                eligible_at_ns: now_ns,
            },
        );
    }
    let _ = core.phase5.state_store.save_event_deliveries(&deliveries);
}
