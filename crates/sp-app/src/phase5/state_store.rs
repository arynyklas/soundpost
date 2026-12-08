// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Durable atomic on-disk persistence for Phase 5 auxiliary state exceeding
//! `InstanceLedger::MAX_VALUE_BYTES` (artifact intents/ledgers/cancellations, full incident
//! timelines, grouped issues, job corrections/schedule evidence, notification policies) plus
//! AEAD-sealed write-only secrets (`destination_secrets`, `webhook_secrets`, GitLab tokens).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sp_artifacts::artifacts::{
    ArtifactCancelProof, ArtifactReferenceIntent, OriginCursor, ReferenceEntry, ReferenceKind,
    ReferenceLedger,
};
use sp_model::{Cursor, Id, sha256};
use sp_workflow::backup::{DEFAULT_CHUNK_SIZE, decrypt_stream, encrypt_stream};
use sp_workflow::incidents::IncidentState;
use sp_workflow::issues::Issue;
use sp_workflow::notify::NotificationPolicyConfig;

use crate::crypto::OsRng;
use crate::error::AppError;
use crate::phase5::{
    EventWebhookMeta, GitLabEntityLinkState, GitLabOrgConfig, IncidentExternalEvent,
    JobCorrectionEntry, OutboxDeliveryMeta, StoredEventDelivery,
};

const SEALED_SECRETS_AAD: &[u8] = b"soundpost-phase5-secrets-v1";
const SEALED_SECRETS_FILE: &str = "secrets.sealed.spb1";

/// Stored regression evaluation record for an issue & optional release (`C07-4`, `D11-2`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegressionExplanationRecord {
    pub issue: String,
    pub occurrence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_release: Option<String>,
    pub event_time_ns: i64,
    pub resolution_time_ns: i64,
    pub window_ns: i64,
    pub eligible: bool,
    pub ancestry_known: bool,
    pub reopened: bool,
    pub reason: String,
    pub frontier: Vec<String>,
    pub threshold: u32,
    pub qualifying: u32,
}

/// Persisted job schedule definition metadata matching the console & catalogue contract.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredJobDefinitionMeta {
    pub revision: u64,
    pub effective_from_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    pub grace_ns: i64,
    pub max_runtime_ns: i64,
    pub observer_stale_after_ns: i64,
    pub overlap: String,
    #[serde(default)]
    pub retired: bool,
    #[serde(default)]
    pub revisions_count: usize,
}

/// Persisted external schedule-observer attestation for a job (`C07-5`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredJobObserverEvidence {
    pub observer: String,
    pub observed_at_ns: i64,
    pub complete_through_ns: i64,
    pub healthy: bool,
}

/// Persisted audited correction targeting a specific terminal job attempt (`C07-5`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredAttemptCorrection {
    pub attempt_id: String,
    pub version: u64,
    pub state: String,
    pub reason: String,
    pub actor: String,
    pub at_ns: i64,
    pub command: String,
}

/// Persisted notification policy with monotonic revision and idempotent command log.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredNotificationPolicy {
    pub config: NotificationPolicyConfig,
    pub revision: u64,
    #[serde(default)]
    pub notification_revision: u64,
    #[serde(default)]
    pub max_suppression_ns: i64,
    #[serde(default)]
    pub regression_min: u32,
    #[serde(default)]
    pub retention_revisions: BTreeMap<String, u64>,
    #[serde(default)]
    pub commands: BTreeMap<String, u64>,
}

/// Write-only secrets persisted ONLY inside `secrets.sealed.spb1` (ChaCha20-Poly1305 AEAD).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SealedPhase5Secrets {
    #[serde(default)]
    pub destination_secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub webhook_secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub previous_webhook_secrets: BTreeMap<String, (String, i64)>,
    #[serde(default)]
    pub gitlab_tokens: BTreeMap<String, String>,
    #[serde(default)]
    pub gitlab_org_tokens: BTreeMap<String, String>,
}

impl core::fmt::Debug for SealedPhase5Secrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedPhase5Secrets")
            .field("destination_count", &self.destination_secrets.len())
            .field("webhook_count", &self.webhook_secrets.len())
            .field(
                "previous_webhook_count",
                &self.previous_webhook_secrets.len(),
            )
            .field("gitlab_count", &self.gitlab_tokens.len())
            .field("gitlab_org_count", &self.gitlab_org_tokens.len())
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct StoredReferenceEntry {
    kind: ReferenceKind,
    group: String,
    index: u64,
    retain_until_ns: i64,
    released: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredReferenceLedger {
    seq: u64,
    retired: bool,
    entries: Vec<StoredReferenceEntry>,
}

impl From<&ReferenceLedger> for StoredReferenceLedger {
    fn from(l: &ReferenceLedger) -> Self {
        Self {
            seq: l.seq,
            retired: l.retired,
            entries: l
                .entries
                .iter()
                .map(|e| StoredReferenceEntry {
                    kind: e.origin.kind,
                    group: e.origin.cursor.group.to_string(),
                    index: e.origin.cursor.index,
                    retain_until_ns: e.retain_until_ns,
                    released: e.released,
                })
                .collect(),
        }
    }
}

impl StoredReferenceLedger {
    fn into_ledger(self) -> ReferenceLedger {
        ReferenceLedger {
            seq: self.seq,
            retired: self.retired,
            entries: self
                .entries
                .into_iter()
                .filter_map(|e| {
                    let group = e.group.parse::<Id>().ok()?;
                    Some(ReferenceEntry {
                        origin: OriginCursor {
                            kind: e.kind,
                            cursor: Cursor {
                                group,
                                index: e.index,
                            },
                        },
                        retain_until_ns: e.retain_until_ns,
                        released: e.released,
                    })
                })
                .collect(),
        }
    }
}

/// Durable atomic on-disk store rooted at `<data_dir>/phase5_state/`.
pub struct Phase5StateStore {
    root: PathBuf,
    secret_key: [u8; 32],
    secrets_lock: Mutex<()>,
}

impl Phase5StateStore {
    /// Opens (and creates if absent) `<data_dir>/phase5_state/` with `0700` permissions.
    pub fn open(data_dir: &Path, envelope_key: [u8; 32]) -> Result<Self, AppError> {
        let root = data_dir.join("phase5_state");
        for sub in ["", "artifacts", "incidents", "issues", "jobs", "policies"] {
            let dir = if sub.is_empty() {
                root.clone()
            } else {
                root.join(sub)
            };
            std::fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let mut key_mat = Vec::with_capacity(32 + SEALED_SECRETS_AAD.len());
        key_mat.extend_from_slice(&envelope_key);
        key_mat.extend_from_slice(SEALED_SECRETS_AAD);
        let secret_key = sha256(&key_mat);
        Ok(Self {
            root,
            secret_key,
            secrets_lock: Mutex::new(()),
        })
    }

    pub fn save_artifact_intent(&self, intent: &ArtifactReferenceIntent) -> Result<(), AppError> {
        let path = self.root.join("artifacts").join(format!(
            "intent_{}_{}_{}.json",
            intent.map.manifest.org.0, intent.map.manifest.project.0, intent.id.0
        ));
        write_json_atomic(&path, intent)
    }

    pub fn load_artifact_intents(&self) -> Vec<ArtifactReferenceIntent> {
        load_json_prefix(&self.root.join("artifacts"), "intent_")
    }

    pub fn save_artifact_ledger(
        &self,
        org: Id,
        project: Id,
        root: Id,
        ledger: &ReferenceLedger,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("artifacts")
            .join(format!("ledger_{org}_{project}_{root}.json"));
        let dto = StoredReferenceLedger::from(ledger);
        write_json_atomic(&path, &dto)
    }

    pub fn load_artifact_ledgers(&self) -> BTreeMap<(Id, Id, Id), ReferenceLedger> {
        let mut out = BTreeMap::new();
        let dir = self.root.join("artifacts");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let Some(rest) = s
                .strip_prefix("ledger_")
                .and_then(|r| r.strip_suffix(".json"))
            else {
                continue;
            };
            let parts: Vec<&str> = rest.split('_').collect();
            if parts.len() != 3 {
                continue;
            }
            if let (Ok(org), Ok(proj), Ok(root)) = (
                parts[0].parse::<Id>(),
                parts[1].parse::<Id>(),
                parts[2].parse::<Id>(),
            ) && let Ok(raw) = std::fs::read(entry.path())
                && let Ok(dto) = serde_json::from_slice::<StoredReferenceLedger>(&raw)
            {
                out.insert((org, proj, root), dto.into_ledger());
            }
        }
        out
    }

    pub fn save_artifact_cancel(&self, proof: &ArtifactCancelProof) -> Result<(), AppError> {
        let path = self.root.join("artifacts").join(format!(
            "cancel_{}_{}_{}.json",
            proof.org.0, proof.project.0, proof.root.0
        ));
        write_json_atomic(&path, proof)
    }

    pub fn load_artifact_cancels(&self) -> Vec<ArtifactCancelProof> {
        load_json_prefix(&self.root.join("artifacts"), "cancel_")
    }

    pub fn save_incident(
        &self,
        org: Id,
        project: Id,
        inc_id: Id,
        state: &IncidentState,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("incidents")
            .join(format!("inc_{org}_{project}_{inc_id}.json"));
        write_json_atomic(&path, state)
    }

    pub fn load_incidents(&self) -> Vec<IncidentState> {
        load_json_prefix(&self.root.join("incidents"), "inc_")
    }

    pub fn save_issue(
        &self,
        org: Id,
        project: Id,
        group_id: Id,
        issue: &Issue,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("issues")
            .join(format!("iss_{org}_{project}_{group_id}.json"));
        write_json_atomic(&path, issue)
    }

    pub fn load_issues(&self) -> Vec<Issue> {
        load_json_prefix(&self.root.join("issues"), "iss_")
    }

    pub fn save_issue_regressions(
        &self,
        org: Id,
        project: Id,
        group_id: Id,
        entries: &[RegressionExplanationRecord],
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("issues")
            .join(format!("reg_{org}_{project}_{group_id}.json"));
        write_json_atomic(&path, entries)
    }

    pub fn load_issue_regressions(
        &self,
    ) -> BTreeMap<(Id, Id, Id), Vec<RegressionExplanationRecord>> {
        load_keyed_triple_json(&self.root.join("issues"), "reg_")
    }

    pub fn save_job_definition_meta(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        meta: &StoredJobDefinitionMeta,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("jobs")
            .join(format!("defmeta_{org}_{project}_{job_id}.json"));
        write_json_atomic(&path, meta)
    }

    pub fn load_job_definition_meta(&self) -> BTreeMap<(Id, Id, Id), StoredJobDefinitionMeta> {
        load_keyed_triple_json(&self.root.join("jobs"), "defmeta_")
    }

    pub fn save_job_observer(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        obs: &StoredJobObserverEvidence,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("jobs")
            .join(format!("obs_{org}_{project}_{job_id}.json"));
        write_json_atomic(&path, obs)
    }

    pub fn load_job_observers(&self) -> BTreeMap<(Id, Id, Id), StoredJobObserverEvidence> {
        load_keyed_triple_json(&self.root.join("jobs"), "obs_")
    }

    pub fn save_job_attempt_corrections(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        entries: &[StoredAttemptCorrection],
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("jobs")
            .join(format!("attcorr_{org}_{project}_{job_id}.json"));
        write_json_atomic(&path, entries)
    }

    pub fn load_job_attempt_corrections(
        &self,
    ) -> BTreeMap<(Id, Id, Id), Vec<StoredAttemptCorrection>> {
        load_keyed_triple_json(&self.root.join("jobs"), "attcorr_")
    }

    pub fn save_job_corrections(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        entries: &[JobCorrectionEntry],
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("jobs")
            .join(format!("corr_{org}_{project}_{job_id}.json"));
        write_json_atomic(&path, entries)
    }

    pub fn load_job_corrections(&self) -> BTreeMap<(Id, Id, Id), Vec<JobCorrectionEntry>> {
        load_keyed_triple_json(&self.root.join("jobs"), "corr_")
    }

    pub fn save_job_schedule_evidence(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        entries: &[serde_json::Value],
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("jobs")
            .join(format!("sched_{org}_{project}_{job_id}.json"));
        write_json_atomic(&path, entries)
    }

    pub fn load_job_schedule_evidence(&self) -> BTreeMap<(Id, Id, Id), Vec<serde_json::Value>> {
        load_keyed_triple_json(&self.root.join("jobs"), "sched_")
    }

    pub fn save_notification_policy(
        &self,
        org: Id,
        project: Id,
        policy: &StoredNotificationPolicy,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("policies")
            .join(format!("notify_{org}_{project}.json"));
        write_json_atomic(&path, policy)
    }

    pub fn load_notification_policies(&self) -> BTreeMap<(Id, Id), StoredNotificationPolicy> {
        let mut out = BTreeMap::new();
        let dir = self.root.join("policies");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let Some(rest) = s
                .strip_prefix("notify_")
                .and_then(|r| r.strip_suffix(".json"))
            else {
                continue;
            };
            let parts: Vec<&str> = rest.split('_').collect();
            if parts.len() != 2 {
                continue;
            }
            if let (Ok(org), Ok(proj)) = (parts[0].parse::<Id>(), parts[1].parse::<Id>())
                && let Ok(raw) = std::fs::read(entry.path())
                && let Ok(pol) = serde_json::from_slice::<StoredNotificationPolicy>(&raw)
            {
                out.insert((org, proj), pol);
            }
        }
        out
    }

    pub fn save_destination_commands(
        &self,
        org: Id,
        commands: &BTreeMap<String, serde_json::Value>,
    ) -> Result<(), AppError> {
        let path = self
            .root
            .join("policies")
            .join(format!("dest_cmds_{org}.json"));
        write_json_atomic(&path, commands)
    }

    pub fn load_destination_commands(&self) -> BTreeMap<(Id, String), serde_json::Value> {
        let mut out = BTreeMap::new();
        let dir = self.root.join("policies");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let Some(org_s) = s
                .strip_prefix("dest_cmds_")
                .and_then(|r| r.strip_suffix(".json"))
            else {
                continue;
            };
            if let Ok(org) = org_s.parse::<Id>()
                && let Ok(raw) = std::fs::read(entry.path())
                && let Ok(cmds) =
                    serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(&raw)
            {
                for (cid, val) in cmds {
                    out.insert((org, cid), val);
                }
            }
        }
        out
    }

    /// Atomically writes `secrets` AEAD-encrypted with ChaCha20-Poly1305 (`mode 0600`).
    pub fn save_sealed_secrets(&self, secrets: &SealedPhase5Secrets) -> Result<(), AppError> {
        let _guard = self
            .secrets_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let plain = serde_json::to_vec(secrets)
            .map_err(|e| AppError::InvalidConfig(format!("encode phase5 secrets: {e}")))?;
        let enc = encrypt_stream(
            &self.secret_key,
            SEALED_SECRETS_AAD,
            &plain,
            DEFAULT_CHUNK_SIZE,
        )
        .map_err(|e| AppError::InvalidConfig(format!("encrypt phase5 secrets: {e}")))?;
        write_atomic_private(&self.root.join(SEALED_SECRETS_FILE), &enc.ciphertext, 0o600)
            .map_err(AppError::Io)
    }

    /// Loads and authenticates `secrets.sealed.spb1` (returns empty if no secrets yet saved).
    pub fn load_sealed_secrets(&self) -> Result<SealedPhase5Secrets, AppError> {
        let _guard = self
            .secrets_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = self.root.join(SEALED_SECRETS_FILE);
        if !path.exists() {
            return Ok(SealedPhase5Secrets::default());
        }
        let ct = std::fs::read(&path)?;
        let plain = decrypt_stream(
            &self.secret_key,
            SEALED_SECRETS_AAD,
            &ct,
            DEFAULT_CHUNK_SIZE,
        )
        .map_err(|e| AppError::InvalidConfig(format!("decrypt phase5 secrets failed: {e}")))?;
        serde_json::from_slice(&plain)
            .map_err(|e| AppError::InvalidConfig(format!("parse phase5 secrets failed: {e}")))
    }

    pub fn save_release_meta(
        &self,
        org: Id,
        project: Id,
        release_id: Id,
        meta: &serde_json::Value,
    ) -> Result<(), AppError> {
        let dir = self.root.join("releases");
        let _ = std::fs::create_dir_all(&dir);
        write_json_atomic(
            &dir.join(format!("{org}_{project}_{release_id}.json")),
            meta,
        )
    }

    pub fn load_release_meta(
        &self,
        org: Id,
        project: Id,
        release_id: Id,
    ) -> Option<serde_json::Value> {
        let path = self
            .root
            .join("releases")
            .join(format!("{org}_{project}_{release_id}.json"));
        let raw = std::fs::read(&path).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub fn save_incident_action_reasons(
        &self,
        reasons: &BTreeMap<(String, String, String, u64), String>,
    ) -> Result<(), AppError> {
        let rows: Vec<(String, String, String, u64, String)> = reasons
            .iter()
            .map(|((o, p, i, v), r)| (o.clone(), p.clone(), i.clone(), *v, r.clone()))
            .collect();
        write_json_atomic(
            &self.root.join("incidents").join("action_reasons.json"),
            &rows,
        )
    }

    pub fn load_incident_action_reasons(&self) -> BTreeMap<(String, String, String, u64), String> {
        let path = self.root.join("incidents").join("action_reasons.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<Vec<(String, String, String, u64, String)>>(&raw)
        else {
            return BTreeMap::new();
        };
        rows.into_iter()
            .map(|(o, p, i, v, r)| ((o, p, i, v), r))
            .collect()
    }

    pub fn save_outbox_delivery_meta(
        &self,
        meta: &BTreeMap<(Id, Id), OutboxDeliveryMeta>,
    ) -> Result<(), AppError> {
        let rows: Vec<&OutboxDeliveryMeta> = meta.values().collect();
        write_json_atomic(
            &self.root.join("policies").join("outbox_delivery_meta.json"),
            &rows,
        )
    }

    pub fn load_outbox_delivery_meta(&self) -> BTreeMap<(Id, Id), OutboxDeliveryMeta> {
        let path = self.root.join("policies").join("outbox_delivery_meta.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<Vec<OutboxDeliveryMeta>>(&raw) else {
            return BTreeMap::new();
        };
        rows.into_iter()
            .map(|m| ((m.org, m.intent_id), m))
            .collect()
    }

    pub fn save_gitlab_org_configs(
        &self,
        configs: &BTreeMap<Id, GitLabOrgConfig>,
    ) -> Result<(), AppError> {
        let rows: Vec<(String, &GitLabOrgConfig)> =
            configs.iter().map(|(k, v)| (k.to_string(), v)).collect();
        write_json_atomic(
            &self.root.join("policies").join("gitlab_org_configs.json"),
            &rows,
        )
    }

    pub fn load_gitlab_org_configs(&self) -> BTreeMap<Id, GitLabOrgConfig> {
        let path = self.root.join("policies").join("gitlab_org_configs.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<Vec<(String, GitLabOrgConfig)>>(&raw) else {
            return BTreeMap::new();
        };
        rows.into_iter()
            .filter_map(|(k, v)| k.parse::<Id>().ok().map(|id| (id, v)))
            .collect()
    }

    pub fn save_gitlab_entity_links(
        &self,
        links: &BTreeMap<(Id, Id, String, Id), GitLabEntityLinkState>,
    ) -> Result<(), AppError> {
        let rows: Vec<&GitLabEntityLinkState> = links.values().collect();
        write_json_atomic(
            &self.root.join("policies").join("gitlab_entity_links.json"),
            &rows,
        )
    }

    pub fn load_gitlab_entity_links(
        &self,
    ) -> BTreeMap<(Id, Id, String, Id), GitLabEntityLinkState> {
        let path = self.root.join("policies").join("gitlab_entity_links.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<Vec<GitLabEntityLinkState>>(&raw) else {
            return BTreeMap::new();
        };
        rows.into_iter()
            .map(|l| ((l.org, l.project, l.kind.clone(), l.entity_id), l))
            .collect()
    }

    pub fn save_incident_external_events(
        &self,
        events: &BTreeMap<(Id, Id, Id), Vec<IncidentExternalEvent>>,
    ) -> Result<(), AppError> {
        let rows: Vec<(String, String, String, &Vec<IncidentExternalEvent>)> = events
            .iter()
            .map(|((o, p, i), v)| (o.to_string(), p.to_string(), i.to_string(), v))
            .collect();
        write_json_atomic(
            &self.root.join("incidents").join("external_events.json"),
            &rows,
        )
    }

    pub fn load_incident_external_events(
        &self,
    ) -> BTreeMap<(Id, Id, Id), Vec<IncidentExternalEvent>> {
        let path = self.root.join("incidents").join("external_events.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<
            Vec<(String, String, String, Vec<IncidentExternalEvent>)>,
        >(&raw) else {
            return BTreeMap::new();
        };
        rows.into_iter()
            .filter_map(|(o, p, i, v)| {
                Some(((o.parse().ok()?, p.parse().ok()?, i.parse().ok()?), v))
            })
            .collect()
    }

    pub fn save_event_webhook_meta(
        &self,
        meta: &BTreeMap<(Id, Id), EventWebhookMeta>,
    ) -> Result<(), AppError> {
        let rows: Vec<&EventWebhookMeta> = meta.values().collect();
        write_json_atomic(
            &self.root.join("policies").join("event_webhook_meta.json"),
            &rows,
        )
    }

    pub fn load_event_webhook_meta(&self) -> BTreeMap<(Id, Id), EventWebhookMeta> {
        let path = self.root.join("policies").join("event_webhook_meta.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<Vec<EventWebhookMeta>>(&raw) else {
            return BTreeMap::new();
        };
        rows.into_iter().map(|m| ((m.org, m.id), m)).collect()
    }

    pub fn save_event_deliveries(
        &self,
        deliveries: &BTreeMap<(Id, Id), StoredEventDelivery>,
    ) -> Result<(), AppError> {
        let rows: Vec<&StoredEventDelivery> = deliveries.values().collect();
        write_json_atomic(
            &self.root.join("policies").join("event_deliveries.json"),
            &rows,
        )
    }

    pub fn load_event_deliveries(&self) -> BTreeMap<(Id, Id), StoredEventDelivery> {
        let path = self.root.join("policies").join("event_deliveries.json");
        let Ok(raw) = std::fs::read(&path) else {
            return BTreeMap::new();
        };
        let Ok(rows) = serde_json::from_slice::<Vec<StoredEventDelivery>>(&raw) else {
            return BTreeMap::new();
        };
        rows.into_iter().map(|d| ((d.org, d.id), d)).collect()
    }
}

pub(crate) fn write_json_atomic<T: Serialize + ?Sized>(
    path: &Path,
    val: &T,
) -> Result<(), AppError> {
    let raw = serde_json::to_vec(val)
        .map_err(|e| AppError::InvalidConfig(format!("encode phase5 json: {e}")))?;
    write_atomic_private(path, &raw, 0o600).map_err(AppError::Io)
}

pub(crate) fn write_atomic_private(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), std::io::Error> {
    use std::io::Write;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_owned());
    let tmp_name = format!(".{file_name}.{}.tmp", OsRng.random_hex(6));
    let tmp = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?
    };
    #[cfg(not(unix))]
    let mut file = {
        let _ = mode;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn load_json_prefix<T: for<'de> Deserialize<'de>>(dir: &Path, prefix: &str) -> Vec<T> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.starts_with(prefix) && s.ends_with(".json") {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    paths.sort();
    for p in paths {
        if let Ok(raw) = std::fs::read(&p)
            && let Ok(val) = serde_json::from_slice::<T>(&raw)
        {
            out.push(val);
        }
    }
    out
}

fn load_keyed_triple_json<T: for<'de> Deserialize<'de>>(
    dir: &Path,
    prefix: &str,
) -> BTreeMap<(Id, Id, Id), T> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        let Some(rest) = s.strip_prefix(prefix).and_then(|r| r.strip_suffix(".json")) else {
            continue;
        };
        let parts: Vec<&str> = rest.split('_').collect();
        if parts.len() != 3 {
            continue;
        }
        if let (Ok(org), Ok(proj), Ok(ent)) = (
            parts[0].parse::<Id>(),
            parts[1].parse::<Id>(),
            parts[2].parse::<Id>(),
        ) && let Ok(raw) = std::fs::read(entry.path())
            && let Ok(val) = serde_json::from_slice::<T>(&raw)
        {
            out.insert((org, proj, ent), val);
        }
    }
    out
}
