//! Complete in-memory projection of control-plane per-record ledger tables and deterministic
//! table digests (`plan2` Task 2.17, `C05-16`).

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::command::{Precondition, RecordKey};
use crate::layout::LayoutTable;
use crate::retry::{RetryConfig, RetryTable};
use crate::table::{
    AdmissionLedger, AuthorityLedger, BookLedger, InstanceLedger, LayoutLedger, LedgerTable,
    LoginLedger, OutboxLedger, SettlementLedger,
};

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

    /// Returns the current per-record version of `key` (`0` if absent).
    pub fn record_version(&self, key: &RecordKey) -> u64 {
        match key {
            RecordKey::Book { org, book_id } => self.books.version(*org, *book_id),
            RecordKey::InstanceRecord { key } => self.instances.version(key),
            RecordKey::LoginSession {
                principal,
                session_id,
            } => self.logins.version(*principal, *session_id),
            RecordKey::Node { node_id } => self.layout.node_version(*node_id),
            RecordKey::GroupLayout { group } => self.layout.group_version(*group),
            RecordKey::OrgAuthority { org } => self.authority.org_version(*org),
            RecordKey::ProjectAuthority { org, project } => {
                self.authority.project_version(*org, *project)
            }
            RecordKey::Admission { reservation_id } => self.admissions.version(*reservation_id),
            RecordKey::Settlement { window_id, scope } => {
                self.settlements.version(*window_id, *scope)
            }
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
            overall,
        }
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
    }
}
