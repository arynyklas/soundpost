//! Complete in-memory projection of control-plane per-record ledger tables and deterministic
//! table digests (`plan2` Task 2.17, `C05-16`).

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::{Cause, Id, Signal};

use crate::audit::AuditLedger;
use crate::command::{Precondition, RecordKey};
use crate::erase::ErasureLedger;
use crate::fence::SagaLedger;
use crate::layout::LayoutTable;
use crate::policy::PolicyLedger;
use crate::pump::EffectHwmLedger;
use crate::registry::{
    EffectiveVisibility, RegistryLedger, resolve_principal_visibility, resolve_retention_deadlines,
};
use crate::reserve::{ProjectSeriesLedger, QuotaLedger, ReservationLedger};
use crate::retry::{RetryConfig, RetryTable};
use crate::rules_ledger::RulesLedger;
use crate::table::{
    AdmissionLedger, AuthorityLedger, BookLedger, EvaluationLedger, InstanceLedger, LayoutLedger,
    LedgerTable, LoginLedger, OutboxLedger, PlanLedger, SettlementLedger,
};
use crate::workflow_ledger::WorkflowLedger;

/// Per-table and overall deterministic SHA-256 digests of [`ControlState`] (`C05-16`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlDigests {
    pub revision: u64,
    pub applied_term: u64,
    pub applied_index: u64,
    pub exclusion_floor: u64,
    pub admission: [u8; 32],
    pub settlement: [u8; 32],
    pub retry: [u8; 32],
    pub book: [u8; 32],
    pub instance: [u8; 32],
    pub login: [u8; 32],
    pub layout: [u8; 32],
    pub authority: [u8; 32],
    pub outbox: [u8; 32],
    pub reservation: [u8; 32],
    pub quota: [u8; 32],
    pub series: [u8; 32],
    pub saga: [u8; 32],
    pub policy: [u8; 32],
    pub audit: [u8; 32],
    pub effect_hwm: [u8; 32],
    pub plan: [u8; 32],
    pub evaluation: [u8; 32],
    pub erasure: [u8; 32],
    pub registry: [u8; 32],
    pub rules: [u8; 32],
    pub workflow: [u8; 32],
    pub overall: [u8; 32],
}

/// Authoritative in-memory control state machine composed exclusively of named per-record ledger
/// tables behind [`LedgerTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlState {
    pub(crate) control_group: Id,
    pub(crate) revision: u64,
    pub(crate) applied_term: u64,
    pub(crate) applied_index: u64,
    pub(crate) last_admission_seq: u64,
    pub(crate) last_admitted_at_ns: i64,
    pub(crate) next_outbox_seq: u64,
    pub(crate) admissions: AdmissionLedger,
    pub(crate) settlements: SettlementLedger,
    pub(crate) retry: RetryTable,
    pub(crate) books: BookLedger,
    pub(crate) instances: InstanceLedger,
    pub(crate) logins: LoginLedger,
    pub(crate) layout: LayoutLedger,
    pub(crate) authority: AuthorityLedger,
    pub(crate) outbox: OutboxLedger,
    pub(crate) reservations: ReservationLedger,
    pub(crate) quotas: QuotaLedger,
    pub(crate) series: ProjectSeriesLedger,
    pub(crate) sagas: SagaLedger,
    pub(crate) policies: PolicyLedger,
    pub(crate) audits: AuditLedger,
    pub(crate) effect_hwms: EffectHwmLedger,
    pub(crate) plans: PlanLedger,
    pub(crate) evaluations: EvaluationLedger,
    pub(crate) erasure: ErasureLedger,
    pub(crate) registry: RegistryLedger,
    pub(crate) rules: RulesLedger,
    pub(crate) workflow: WorkflowLedger,
}

impl ControlState {
    pub fn new(control_group: Id, retry_config: RetryConfig) -> ControlState {
        ControlState {
            control_group,
            revision: 0,
            applied_term: 0,
            applied_index: 0,
            last_admission_seq: 0,
            last_admitted_at_ns: 0,
            next_outbox_seq: 1,
            admissions: AdmissionLedger::default(),
            settlements: SettlementLedger::default(),
            retry: RetryTable::new(retry_config),
            books: BookLedger::default(),
            instances: InstanceLedger::default(),
            logins: LoginLedger::default(),
            layout: LayoutLedger::default(),
            authority: AuthorityLedger::default(),
            outbox: OutboxLedger::default(),
            reservations: ReservationLedger::default(),
            quotas: QuotaLedger::default(),
            series: ProjectSeriesLedger::default(),
            sagas: SagaLedger::default(),
            policies: PolicyLedger::default(),
            audits: AuditLedger::default(),
            effect_hwms: EffectHwmLedger::default(),
            plans: PlanLedger::default(),
            evaluations: EvaluationLedger::default(),
            erasure: ErasureLedger::default(),
            registry: RegistryLedger::default(),
            rules: RulesLedger::default(),
            workflow: WorkflowLedger::default(),
        }
    }

    pub fn with_layout(
        control_group: Id,
        retry_config: RetryConfig,
        layout: LayoutTable,
    ) -> ControlState {
        let mut s = ControlState::new(control_group, retry_config);
        s.layout = LayoutLedger::with_table(layout);
        s
    }

    pub fn control_group(&self) -> Id {
        self.control_group
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn applied_term(&self) -> u64 {
        self.applied_term
    }

    pub fn applied_index(&self) -> u64 {
        self.applied_index
    }

    pub fn last_admission_seq(&self) -> u64 {
        self.last_admission_seq
    }

    pub fn last_admitted_at_ns(&self) -> i64 {
        self.last_admitted_at_ns
    }

    pub fn admissions(&self) -> &AdmissionLedger {
        &self.admissions
    }

    pub fn settlements(&self) -> &SettlementLedger {
        &self.settlements
    }

    pub fn retry(&self) -> &RetryTable {
        &self.retry
    }

    pub fn books(&self) -> &BookLedger {
        &self.books
    }

    pub fn instances(&self) -> &InstanceLedger {
        &self.instances
    }

    pub fn logins(&self) -> &LoginLedger {
        &self.logins
    }

    pub fn layout(&self) -> &LayoutLedger {
        &self.layout
    }

    pub fn authority(&self) -> &AuthorityLedger {
        &self.authority
    }

    pub fn outbox(&self) -> &OutboxLedger {
        &self.outbox
    }

    pub fn reservations(&self) -> &ReservationLedger {
        &self.reservations
    }

    pub fn quotas(&self) -> &QuotaLedger {
        &self.quotas
    }

    pub fn series(&self) -> &ProjectSeriesLedger {
        &self.series
    }

    pub fn sagas(&self) -> &SagaLedger {
        &self.sagas
    }

    pub fn policies(&self) -> &PolicyLedger {
        &self.policies
    }

    pub fn audits(&self) -> &AuditLedger {
        &self.audits
    }

    pub fn effect_hwms(&self) -> &EffectHwmLedger {
        &self.effect_hwms
    }

    pub fn plans(&self) -> &PlanLedger {
        &self.plans
    }

    pub fn evaluations(&self) -> &EvaluationLedger {
        &self.evaluations
    }

    pub fn erasure(&self) -> &ErasureLedger {
        &self.erasure
    }

    pub fn registry(&self) -> &RegistryLedger {
        &self.registry
    }

    pub fn rules(&self) -> &RulesLedger {
        &self.rules
    }

    pub fn workflow(&self) -> &WorkflowLedger {
        &self.workflow
    }

    /// Proposal-time immutability guard for terminal job attempts (`P-ingest-2`).
    /// Callers run this under the same ordering at proposal time; [`crate::apply::apply`] enforces
    /// the identical check again at apply time.
    pub fn check_job_attempt_proposal(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        attempt_id: Id,
    ) -> Result<(), Cause> {
        self.workflow
            .check_job_attempt_mutable(org, project, job_id, run_id, attempt_id)
    }

    /// Reconciles persisted audit sequence high-water marks stored in `RegistryLedger` back into
    /// `AuditLedger` after loading from disk or snapshot so pruning the newest audit record can
    /// never cause global or per-org audit sequence reuse across restarts (`D4-5`, `O47-1`).
    pub(crate) fn reconcile_audit_hwms(&mut self) {
        self.audits.restore_hwms(
            self.registry.audit_global_hwm(),
            self.registry.audit_org_hwms(),
        );
    }

    /// Computes exact per-signal receipt deadlines from resolved org/project retention settings
    /// (defaults + audited overrides), NEVER from source-policy day counts (`O21-1`).
    pub fn resolve_retention_deadlines(
        &self,
        org: Id,
        project: Id,
        signal_kinds: &[Signal],
        now_ns: i64,
    ) -> BTreeMap<Signal, i64> {
        resolve_retention_deadlines(self, org, project, signal_kinds, now_ns)
    }

    /// Resolves effective permissions, restricted-source visibility, and canonical
    /// `sp-auth/visibility-fingerprint/v1` digest for `(org, principal)` (`O14-1`).
    pub fn resolve_principal_visibility(&self, org: Id, principal: Id) -> EffectiveVisibility {
        resolve_principal_visibility(self, org, principal)
    }

    /// Scrubs all erased org/project records in memory and records control scrub completion at
    /// `generation` (used by sans-IO simulation harnesses without an on-disk `ControlDomain`).
    pub fn complete_in_memory_scrub(&mut self, generation: u64) -> usize {
        let removed = self.scrub_erased_scopes();
        self.erasure.scrub_mut().on_scrubbed(generation);
        removed
    }

    /// Key-prefix filter removing all scoped records belonging to erased organizations and
    /// erased projects across control ledger tables (`O41-1`).
    pub(crate) fn scrub_erased_scopes(&mut self) -> usize {
        let erased_orgs = self.erasure.scrub().erased_orgs.clone();
        let erased_projects = self.erasure.scrub().erased_projects.clone();
        if erased_orgs.is_empty() && erased_projects.is_empty() {
            return 0;
        }
        let mut removed = 0usize;
        removed += self.books.scrub_scopes(&erased_orgs);
        removed += self.admissions.scrub_scopes(&erased_orgs, &erased_projects);
        removed += self
            .settlements
            .scrub_scopes(&erased_orgs, &erased_projects);
        removed += self
            .reservations
            .scrub_scopes(&erased_orgs, &erased_projects);
        removed += self.quotas.scrub_scopes(&erased_orgs, &erased_projects);
        removed += self.series.scrub_scopes(&erased_orgs, &erased_projects);
        removed += self.policies.scrub_scopes(&erased_orgs, &erased_projects);
        removed += self.plans.scrub_scopes(&erased_orgs);
        removed += self.evaluations.scrub_scopes(&erased_orgs);
        removed += self.registry.scrub_scopes(&erased_orgs, &erased_projects);
        removed += self.rules.scrub_scopes(&erased_orgs, &erased_projects);
        removed += self.workflow.scrub_scopes(&erased_orgs, &erased_projects);
        removed
    }

    /// Returns the current per-record version of `key` (`0` if absent).
    pub fn record_version(&self, key: &RecordKey) -> u64 {
        match key {
            RecordKey::Book { org, book_id } => self.books.version(*org, *book_id),
            RecordKey::InstanceRecord { key } => self.instances.version(key),
            RecordKey::LoginSession {
                principal,
                session_id,
            } => {
                let v = self.registry.session_version(*principal, *session_id);
                if v > 0 {
                    v
                } else {
                    self.logins.version(*principal, *session_id)
                }
            }
            RecordKey::Node { node_id } => self.layout.node_version(*node_id),
            RecordKey::GroupLayout { group } => self.layout.group_version(*group),
            RecordKey::OrgAuthority { org } => self.authority.org_version(*org),
            RecordKey::ProjectAuthority { org, project } => {
                self.authority.project_version(*org, *project)
            }
            RecordKey::Admission { reservation_id } => {
                let v = self.reservations.version(*reservation_id);
                if v > 0 {
                    v
                } else {
                    self.admissions.version(*reservation_id)
                }
            }
            RecordKey::Settlement { window_id, scope } => {
                self.settlements.version(*window_id, *scope)
            }
            RecordKey::Quota { target } => self.quotas.version(*target),
            RecordKey::SourcePolicy {
                org,
                project,
                source,
            } => self.policies.version(*org, *project, *source),
            RecordKey::Saga { operation_id } => self.sagas.version(*operation_id),
            RecordKey::Audit { seq } => u64::from(self.audits.get(*seq).is_some()),
            RecordKey::GroupEffectHwm { group } => {
                self.effect_hwms.get(*group).map_or(0, |r| r.version)
            }
            RecordKey::Plan { org, plan_id } => self.plans.version(*org, *plan_id),
            RecordKey::Evaluation {
                org,
                rule_id,
                eval_at_ns,
            } => self.evaluations.version(*org, *rule_id, *eval_at_ns),
            RecordKey::ErasureOp {
                op_id,
                coverage_epoch,
            } => self.erasure.op_version(*op_id, *coverage_epoch),
            RecordKey::LegalHold { hold_id } => self.erasure.hold_version(*hold_id),
            RecordKey::Bootstrap => self.registry.bootstrap_version(),
            RecordKey::RegistryOrg { org } => self.registry.org_version(*org),
            RecordKey::RegistryProject { org, project } => {
                self.registry.project_version(*org, *project)
            }
            RecordKey::RegistryTeam { org, team } => self.registry.team_version(*org, *team),
            RecordKey::RegistryUser { user } => self.registry.user_version(*user),
            RecordKey::RegistryMembership { org, user } => {
                self.registry.membership_version(*org, *user)
            }
            RecordKey::RegistryRoleGrant {
                org,
                project,
                principal,
            } => self.registry.role_grant_version(*org, *project, *principal),
            RecordKey::RegistryTotp { principal } => self.registry.totp_version(*principal),
            RecordKey::RegistryApiToken { org, token_id } => {
                self.registry.api_token_version(*org, *token_id)
            }
            RecordKey::RegistryElevation { elevation_id } => {
                self.registry.elevation_version(*elevation_id)
            }
            RecordKey::RegistrySource {
                org,
                project,
                source,
            } => self.registry.source_version(*org, *project, *source),
            RecordKey::RegistryTypedPolicy {
                org,
                project,
                source,
            } => self.registry.typed_policy_version(*org, *project, *source),
            RecordKey::RegistryRestrictedReader {
                org,
                project,
                source,
                principal,
            } => self
                .registry
                .restricted_reader_version(*org, *project, *source, *principal),
            RecordKey::RegistryRetention { org, project, kind } => self
                .registry
                .retention_override_version(*org, *project, *kind),
            RecordKey::RuleDef {
                org,
                project,
                rule_id,
            } => self.rules.rule_version(*org, *project, *rule_id),
            RecordKey::RuleEvalFence {
                org,
                project,
                rule_id,
                rule_version,
                eval_at_ns,
            } => self
                .rules
                .fence_version(*org, *project, *rule_id, *rule_version, *eval_at_ns),
            RecordKey::ConditionState {
                org,
                project,
                rule_id,
            } => self.rules.condition_version(*org, *project, *rule_id),
            RecordKey::SavedView {
                org,
                project,
                view_id,
            } => self.rules.saved_view_version(*org, *project, *view_id),
            RecordKey::IssueGroup {
                org,
                project,
                group_id,
            } => self.workflow.issue_group_version(*org, *project, *group_id),
            RecordKey::IssueGap {
                org,
                project,
                group_id,
                gap_seq,
            } => self
                .workflow
                .issue_gap(*org, *project, *group_id, *gap_seq)
                .map_or(0, |r| r.version),
            RecordKey::IssueCmd {
                org,
                project,
                group_id,
                cmd_id,
            } => self
                .workflow
                .issue_cmd(*org, *project, *group_id, *cmd_id)
                .map_or(0, |r| r.result_version),
            RecordKey::Incident {
                org,
                project,
                incident_id,
            } => self.workflow.incident_version(*org, *project, *incident_id),
            RecordKey::IncidentLateCmd {
                org,
                project,
                incident_id,
                seq,
            } => u64::from(
                self.workflow
                    .incident_late_cmd(*org, *project, *incident_id, *seq)
                    .is_some(),
            ),
            RecordKey::JobDef {
                org,
                project,
                job_id,
            } => self.workflow.job_def_version(*org, *project, *job_id),
            RecordKey::JobRun {
                org,
                project,
                job_id,
                run_id,
            } => self
                .workflow
                .job_run_version(*org, *project, *job_id, *run_id),
            RecordKey::JobAttempt {
                org,
                project,
                job_id,
                run_id,
                attempt_id,
            } => self
                .workflow
                .job_attempt_version(*org, *project, *job_id, *run_id, *attempt_id),
            RecordKey::OutboxIntent { org, intent_id } => {
                self.workflow.outbox_intent_version(*org, *intent_id)
            }
            RecordKey::Release {
                org,
                project,
                release_id,
            } => self.workflow.release_version(*org, *project, *release_id),
            RecordKey::Deploy {
                org,
                project,
                deploy_id,
            } => self.workflow.deploy_version(*org, *project, *deploy_id),
            RecordKey::GitLabLink {
                org,
                project,
                link_id,
            } => self.workflow.gitlab_link_version(*org, *project, *link_id),
            RecordKey::EventWebhook {
                org,
                project,
                webhook_id,
            } => self
                .workflow
                .event_webhook_version(*org, *project, *webhook_id),
            RecordKey::NotificationDest { org, dest_id } => self
                .workflow
                .notification_destination_version(*org, *dest_id),
            RecordKey::ArtifactRef {
                org,
                project,
                artifact_id,
            } => self
                .workflow
                .artifact_ref_version(*org, *project, *artifact_id),
            RecordKey::ReplayIndex {
                org,
                project,
                replay_id,
            } => self
                .workflow
                .replay_index_version(*org, *project, *replay_id),
            RecordKey::LifecycleEvidence { org, project, seq } => self
                .workflow
                .lifecycle_evidence_version(*org, *project, *seq),
            RecordKey::EntityDeletion {
                org,
                project,
                op_id,
            } => self
                .workflow
                .entity_deletion_version(*org, *project, *op_id),
        }
    }

    /// Evaluates `pre` against the current state without mutating anything (`O102-1`, `C05-18`).
    pub fn check_precondition(&self, pre: &Precondition) -> bool {
        match pre {
            Precondition::None => true,
            Precondition::Version(key, expected) => self.record_version(key) == *expected,
            Precondition::Records(items) => items
                .iter()
                .all(|(key, expected)| self.record_version(key) == *expected),
            Precondition::Global(expected) => self.revision == *expected,
        }
    }

    /// Computes canonical per-table and overall digests (`C05-16`).
    pub fn table_digests(&self) -> ControlDigests {
        let admission = self.admissions.table_digest();
        let settlement = self.settlements.table_digest();
        let retry = self.retry.table_digest();
        let book = self.books.table_digest();
        let instance = self.instances.table_digest();
        let login = self.logins.table_digest();
        let layout = self.layout.table_digest();
        let authority = self.authority.table_digest();
        let outbox = self.outbox.table_digest();
        let reservation = self.reservations.table_digest();
        let quota = self.quotas.table_digest();
        let series = self.series.table_digest();
        let saga = self.sagas.table_digest();
        let policy = self.policies.table_digest();
        let audit = self.audits.table_digest();
        let effect_hwm = self.effect_hwms.table_digest();
        let plan = self.plans.table_digest();
        let evaluation = self.evaluations.table_digest();
        let erasure = self.erasure.table_digest();
        let registry = self.registry.table_digest();
        let rules = self.rules.table_digest();
        let workflow = self.workflow.table_digest();

        let mut h = Sha256::new();
        h.update(b"sp-control-state-v1");
        h.update(self.control_group.as_bytes());
        h.update(self.revision.to_le_bytes());
        h.update(self.applied_term.to_le_bytes());
        h.update(self.applied_index.to_le_bytes());
        h.update(self.retry.exclusion_floor().to_le_bytes());
        for d in [
            &admission,
            &settlement,
            &retry,
            &book,
            &instance,
            &login,
            &layout,
            &authority,
            &outbox,
            &reservation,
            &quota,
            &series,
            &saga,
            &policy,
            &audit,
            &effect_hwm,
            &plan,
            &evaluation,
            &erasure,
            &registry,
            &rules,
            &workflow,
        ] {
            h.update(d);
        }
        let overall: [u8; 32] = h.finalize().into();

        ControlDigests {
            revision: self.revision,
            applied_term: self.applied_term,
            applied_index: self.applied_index,
            exclusion_floor: self.retry.exclusion_floor(),
            admission,
            settlement,
            retry,
            book,
            instance,
            login,
            layout,
            authority,
            outbox,
            reservation,
            quota,
            series,
            saga,
            policy,
            audit,
            effect_hwm,
            plan,
            evaluation,
            erasure,
            registry,
            rules,
            workflow,
            overall,
        }
    }

    /// Computes the legacy pre-Phase-4/5 overall digest (over the original 20 tables) for
    /// backwards-compatible verification of snapshots taken when `rules` and `workflow` are empty.
    pub fn legacy_pre_phase4_state_digest(&self) -> [u8; 32] {
        let d = self.table_digests();
        let mut h = Sha256::new();
        h.update(b"sp-control-state-v1");
        h.update(self.control_group.as_bytes());
        h.update(self.revision.to_le_bytes());
        h.update(self.applied_term.to_le_bytes());
        h.update(self.applied_index.to_le_bytes());
        h.update(self.retry.exclusion_floor().to_le_bytes());
        for td in [
            &d.admission,
            &d.settlement,
            &d.retry,
            &d.book,
            &d.instance,
            &d.login,
            &d.layout,
            &d.authority,
            &d.outbox,
            &d.reservation,
            &d.quota,
            &d.series,
            &d.saga,
            &d.policy,
            &d.audit,
            &d.effect_hwm,
            &d.plan,
            &d.evaluation,
            &d.erasure,
            &d.registry,
        ] {
            h.update(td);
        }
        h.finalize().into()
    }

    /// Overall canonical SHA-256 digest of the control state (`C05-16`).
    pub fn state_digest(&self) -> [u8; 32] {
        self.table_digests().overall
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.admissions.reset_txn_counters();
        self.settlements.reset_txn_counters();
        self.retry.reset_txn_counters();
        self.books.reset_txn_counters();
        self.instances.reset_txn_counters();
        self.logins.reset_txn_counters();
        self.layout.reset_txn_counters();
        self.authority.reset_txn_counters();
        self.outbox.reset_txn_counters();
        self.reservations.reset_txn_counters();
        self.quotas.reset_txn_counters();
        self.series.reset_txn_counters();
        self.sagas.reset_txn_counters();
        self.policies.reset_txn_counters();
        self.audits.reset_txn_counters();
        self.effect_hwms.reset_txn_counters();
        self.plans.reset_txn_counters();
        self.evaluations.reset_txn_counters();
        self.erasure.reset_txn_counters();
        self.registry.reset_txn_counters();
        self.rules.reset_txn_counters();
        self.workflow.reset_txn_counters();
    }
}
