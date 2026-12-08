//! Named per-record control ledger tables behind the narrow [`LedgerTable`] cost/bounds trait
//! (`plan2` Task 2.17, `O84-1`, `I-ctl-1`, D84, D85, D86, D108).
//!
//! No generic `Table<K, V>` abstraction is exposed: each control table has its own closed record
//! schema, strict key/value size ceiling, deterministic SHA-256 table digest, and exact write-set
//! accounting ([`WriteDelta`]).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::command::{
    CommandError, MAX_BOOK_VALUE_BYTES, MAX_INSTANCE_KEY_BYTES, MAX_INSTANCE_VALUE_BYTES,
    push_bytes, push_str, read_bool, read_bytes, read_i64, read_id, read_str, read_u8, read_u16,
    read_u32, read_u64,
};
use crate::effects::OutboxRecord;
use crate::layout::{GroupKind, LayoutTable, NodeId};

/// Narrow cost and bounds contract implemented by every named per-record control table (D84, D85,
/// D86, `plan2` Task 2.17 amendment).
pub trait LedgerTable {
    /// Stable `redb` / snapshot table identifier.
    const NAME: &'static str;
    /// Hard upper bound on any encoded key in this table (D86).
    const MAX_KEY_BYTES: usize;
    /// Hard upper bound on any encoded value in this table (D86).
    const MAX_VALUE_BYTES: usize;

    /// Current number of live records in the table.
    fn record_count(&self) -> usize;
    /// Cumulative encoded key+value bytes written by mutations on this table.
    fn bytes_written(&self) -> u64;
    /// Number of keys mutated during the most recent apply transaction.
    fn touched_keys(&self) -> usize;
    /// Deterministic SHA-256 digest over all live `(key, value)` pairs in canonical key order.
    fn table_digest(&self) -> [u8; 32];
}

/// Identifies one of the closed named per-record control tables in `redb` and snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TableKind {
    Admission = 1,
    Settlement = 2,
    Retry = 3,
    Book = 4,
    Instance = 5,
    Login = 6,
    Layout = 7,
    Authority = 8,
    Outbox = 9,
    Reservation = 10,
    Quota = 11,
    Series = 12,
    Saga = 13,
    Policy = 14,
    Audit = 15,
    EffectHwm = 16,
    Plan = 17,
    Evaluation = 18,
    Erasure = 19,
    Registry = 20,
    Rules = 21,
    Workflow = 22,
}

impl TableKind {
    pub const ALL: [TableKind; 22] = [
        TableKind::Admission,
        TableKind::Settlement,
        TableKind::Retry,
        TableKind::Book,
        TableKind::Instance,
        TableKind::Login,
        TableKind::Layout,
        TableKind::Authority,
        TableKind::Outbox,
        TableKind::Reservation,
        TableKind::Quota,
        TableKind::Series,
        TableKind::Saga,
        TableKind::Policy,
        TableKind::Audit,
        TableKind::EffectHwm,
        TableKind::Plan,
        TableKind::Evaluation,
        TableKind::Erasure,
        TableKind::Registry,
        TableKind::Rules,
        TableKind::Workflow,
    ];

    pub const fn from_u8(v: u8) -> Option<TableKind> {
        match v {
            1 => Some(TableKind::Admission),
            2 => Some(TableKind::Settlement),
            3 => Some(TableKind::Retry),
            4 => Some(TableKind::Book),
            5 => Some(TableKind::Instance),
            6 => Some(TableKind::Login),
            7 => Some(TableKind::Layout),
            8 => Some(TableKind::Authority),
            9 => Some(TableKind::Outbox),
            10 => Some(TableKind::Reservation),
            11 => Some(TableKind::Quota),
            12 => Some(TableKind::Series),
            13 => Some(TableKind::Saga),
            14 => Some(TableKind::Policy),
            15 => Some(TableKind::Audit),
            16 => Some(TableKind::EffectHwm),
            17 => Some(TableKind::Plan),
            18 => Some(TableKind::Evaluation),
            19 => Some(TableKind::Erasure),
            20 => Some(TableKind::Registry),
            21 => Some(TableKind::Rules),
            22 => Some(TableKind::Workflow),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            TableKind::Admission => AdmissionLedger::NAME,
            TableKind::Settlement => SettlementLedger::NAME,
            TableKind::Retry => crate::retry::RetryTable::NAME,
            TableKind::Book => BookLedger::NAME,
            TableKind::Instance => InstanceLedger::NAME,
            TableKind::Login => LoginLedger::NAME,
            TableKind::Layout => LayoutLedger::NAME,
            TableKind::Authority => AuthorityLedger::NAME,
            TableKind::Outbox => OutboxLedger::NAME,
            TableKind::Reservation => crate::reserve::ReservationLedger::NAME,
            TableKind::Quota => crate::reserve::QuotaLedger::NAME,
            TableKind::Series => crate::reserve::ProjectSeriesLedger::NAME,
            TableKind::Saga => crate::fence::SagaLedger::NAME,
            TableKind::Policy => crate::policy::PolicyLedger::NAME,
            TableKind::Audit => crate::audit::AuditLedger::NAME,
            TableKind::EffectHwm => crate::pump::EffectHwmLedger::NAME,
            TableKind::Plan => PlanLedger::NAME,
            TableKind::Evaluation => EvaluationLedger::NAME,
            TableKind::Erasure => crate::erase::ErasureLedger::NAME,
            TableKind::Registry => crate::registry::RegistryLedger::NAME,
            TableKind::Rules => crate::rules_ledger::RulesLedger::NAME,
            TableKind::Workflow => crate::workflow_ledger::WorkflowLedger::NAME,
        }
    }
}

/// One per-record mutation produced by pure apply for durable `redb` persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableMutation {
    pub table: TableKind,
    pub key: Vec<u8>,
    /// `Some(bytes)` inserts/updates the key; `None` deletes it.
    pub value: Option<Vec<u8>>,
}

/// Exact write set of a single applied control command (`O84-1`, `I-ctl-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteDelta {
    pub mutations: Vec<TableMutation>,
}

impl WriteDelta {
    pub fn push_put(&mut self, table: TableKind, key: Vec<u8>, value: Vec<u8>) {
        self.mutations.push(TableMutation {
            table,
            key,
            value: Some(value),
        });
    }

    pub fn push_delete(&mut self, table: TableKind, key: Vec<u8>) {
        self.mutations.push(TableMutation {
            table,
            key,
            value: None,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.mutations.is_empty()
    }

    pub fn touched_keys(&self) -> usize {
        self.mutations.len()
    }

    pub fn bytes_written(&self) -> u64 {
        self.mutations
            .iter()
            .map(|m| (m.key.len() + m.value.as_ref().map_or(0, Vec::len)) as u64)
            .sum()
    }
}

// ------------------------------------------------------------------------------------------------
// 1. AdmissionLedger
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub reservation_id: Id,
    pub org: Id,
    pub project: Id,
    pub slot: u16,
    pub policy_epoch: u64,
    pub bytes: u64,
    pub series: u32,
    pub state: u8,
    pub version: u64,
}

impl AdmissionRecord {
    pub fn key_bytes(reservation_id: Id) -> Vec<u8> {
        reservation_id.as_bytes().to_vec()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(self.reservation_id.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.policy_epoch.to_le_bytes());
        out.extend_from_slice(&self.bytes.to_le_bytes());
        out.extend_from_slice(&self.series.to_le_bytes());
        out.push(self.state);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<AdmissionRecord, CommandError> {
        let mut pos = 0usize;
        let rec = AdmissionRecord {
            reservation_id: read_id(src, &mut pos)?,
            org: read_id(src, &mut pos)?,
            project: read_id(src, &mut pos)?,
            slot: read_u16(src, &mut pos)?,
            policy_epoch: read_u64(src, &mut pos)?,
            bytes: read_u64(src, &mut pos)?,
            series: read_u32(src, &mut pos)?,
            state: read_u8(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionLedger {
    records: BTreeMap<Id, AdmissionRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl AdmissionLedger {
    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &BTreeSet<Id>,
        erased_projects: &BTreeSet<(Id, Id)>,
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|_, rec| {
            !erased_orgs.contains(&rec.org) && !erased_projects.contains(&(rec.org, rec.project))
        });
        before - self.records.len()
    }

    pub fn get(&self, reservation_id: Id) -> Option<&AdmissionRecord> {
        self.records.get(&reservation_id)
    }

    pub fn version(&self, reservation_id: Id) -> u64 {
        self.records.get(&reservation_id).map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Id, &AdmissionRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: AdmissionRecord) -> (Vec<u8>, Vec<u8>) {
        let k = AdmissionRecord::key_bytes(rec.reservation_id);
        let v = rec.encode();
        self.records.insert(rec.reservation_id, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: AdmissionRecord) {
        self.records.insert(rec.reservation_id, rec);
    }
}

impl LedgerTable for AdmissionLedger {
    const NAME: &'static str = "admission_ledger";
    const MAX_KEY_BYTES: usize = 16;
    const MAX_VALUE_BYTES: usize = 128;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for (id, rec) in &self.records {
            let v = rec.encode();
            h.update(id.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 2. SettlementLedger
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementRecord {
    pub window_id: u64,
    pub scope: Id,
    pub admitted_bytes: u64,
    pub settled_bytes: u64,
    pub record_count: u64,
    pub version: u64,
}

impl SettlementRecord {
    pub fn key_bytes(window_id: u64, scope: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(24);
        k.extend_from_slice(&window_id.to_be_bytes());
        k.extend_from_slice(scope.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(&self.window_id.to_le_bytes());
        out.extend_from_slice(self.scope.as_bytes());
        out.extend_from_slice(&self.admitted_bytes.to_le_bytes());
        out.extend_from_slice(&self.settled_bytes.to_le_bytes());
        out.extend_from_slice(&self.record_count.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<SettlementRecord, CommandError> {
        let mut pos = 0usize;
        let rec = SettlementRecord {
            window_id: read_u64(src, &mut pos)?,
            scope: read_id(src, &mut pos)?,
            admitted_bytes: read_u64(src, &mut pos)?,
            settled_bytes: read_u64(src, &mut pos)?,
            record_count: read_u64(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettlementLedger {
    records: BTreeMap<(u64, Id), SettlementRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl SettlementLedger {
    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &BTreeSet<Id>,
        erased_projects: &BTreeSet<(Id, Id)>,
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|&(_, scope), _| {
            !erased_orgs.contains(&scope) && !erased_projects.iter().any(|&(_, p)| p == scope)
        });
        before - self.records.len()
    }

    pub fn get(&self, window_id: u64, scope: Id) -> Option<&SettlementRecord> {
        self.records.get(&(window_id, scope))
    }

    pub fn version(&self, window_id: u64, scope: Id) -> u64 {
        self.records
            .get(&(window_id, scope))
            .map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(u64, Id), &SettlementRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: SettlementRecord) -> (Vec<u8>, Vec<u8>) {
        let k = SettlementRecord::key_bytes(rec.window_id, rec.scope);
        let v = rec.encode();
        self.records.insert((rec.window_id, rec.scope), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: SettlementRecord) {
        self.records.insert((rec.window_id, rec.scope), rec);
    }
}

impl LedgerTable for SettlementLedger {
    const NAME: &'static str = "settlement_ledger";
    const MAX_KEY_BYTES: usize = 24;
    const MAX_VALUE_BYTES: usize = 128;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for ((w, s), rec) in &self.records {
            let v = rec.encode();
            h.update(w.to_be_bytes());
            h.update(s.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 3. BookLedger (generic per-record book fixture, O84-1 / I-ctl-1)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookRecord {
    pub org: Id,
    pub book_id: Id,
    pub version: u64,
    pub value: Vec<u8>,
}

impl BookRecord {
    pub fn key_bytes(org: Id, book_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(32);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(book_id.as_bytes());
        k
    }

    pub fn decode_key(key: &[u8]) -> Result<(Id, Id), CommandError> {
        let mut pos = 0usize;
        let org = read_id(key, &mut pos)?;
        let book_id = read_id(key, &mut pos)?;
        if pos != key.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok((org, book_id))
    }

    /// Compact value encoding omitting the 32-byte `(org, book_id)` already present in the key.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.value.len());
        out.extend_from_slice(&self.version.to_le_bytes());
        push_bytes(&mut out, &self.value);
        out
    }

    pub fn decode_with_key(org: Id, book_id: Id, src: &[u8]) -> Result<BookRecord, CommandError> {
        let mut pos = 0usize;
        let version = read_u64(src, &mut pos)?;
        let value = read_bytes(src, &mut pos, MAX_BOOK_VALUE_BYTES, "book_value")?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(BookRecord {
            org,
            book_id,
            version,
            value,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookLedger {
    records: BTreeMap<(Id, Id), BookRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl BookLedger {
    pub(crate) fn scrub_scopes(&mut self, erased_orgs: &BTreeSet<Id>) -> usize {
        let before = self.records.len();
        self.records
            .retain(|&(org, _), _| !erased_orgs.contains(&org));
        before - self.records.len()
    }

    pub fn get(&self, org: Id, book_id: Id) -> Option<&BookRecord> {
        self.records.get(&(org, book_id))
    }

    pub fn version(&self, org: Id, book_id: Id) -> u64 {
        self.records.get(&(org, book_id)).map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(Id, Id), &BookRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: BookRecord) -> (Vec<u8>, Vec<u8>) {
        let k = BookRecord::key_bytes(rec.org, rec.book_id);
        let v = rec.encode();
        self.records.insert((rec.org, rec.book_id), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn delete(&mut self, org: Id, book_id: Id) -> Option<Vec<u8>> {
        self.records.remove(&(org, book_id))?;
        let k = BookRecord::key_bytes(org, book_id);
        self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
        self.touched_keys += 1;
        Some(k)
    }

    pub(crate) fn load(&mut self, rec: BookRecord) {
        self.records.insert((rec.org, rec.book_id), rec);
    }
}

impl LedgerTable for BookLedger {
    const NAME: &'static str = "book_ledger";
    const MAX_KEY_BYTES: usize = 32;
    const MAX_VALUE_BYTES: usize = 1088;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for ((org, bid), rec) in &self.records {
            let v = rec.encode();
            h.update(org.as_bytes());
            h.update(bid.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 4. InstanceLedger (O102-1)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceRecord {
    pub key: String,
    pub version: u64,
    pub value: Vec<u8>,
}

impl InstanceRecord {
    pub fn key_bytes(key: &str) -> Vec<u8> {
        key.as_bytes().to_vec()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.key.len() + self.value.len());
        push_str(&mut out, &self.key);
        out.extend_from_slice(&self.version.to_le_bytes());
        push_bytes(&mut out, &self.value);
        out
    }

    pub fn decode(src: &[u8]) -> Result<InstanceRecord, CommandError> {
        let mut pos = 0usize;
        let key = read_str(src, &mut pos, MAX_INSTANCE_KEY_BYTES, "instance_key")?;
        let version = read_u64(src, &mut pos)?;
        let value = read_bytes(src, &mut pos, MAX_INSTANCE_VALUE_BYTES, "instance_value")?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(InstanceRecord {
            key,
            version,
            value,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstanceLedger {
    records: BTreeMap<String, InstanceRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl InstanceLedger {
    pub fn get(&self, key: &str) -> Option<&InstanceRecord> {
        self.records.get(key)
    }

    pub fn version(&self, key: &str) -> u64 {
        self.records.get(key).map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &InstanceRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: InstanceRecord) -> (Vec<u8>, Vec<u8>) {
        let k = InstanceRecord::key_bytes(&rec.key);
        let v = rec.encode();
        self.records.insert(rec.key.clone(), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: InstanceRecord) {
        self.records.insert(rec.key.clone(), rec);
    }
}

impl LedgerTable for InstanceLedger {
    const NAME: &'static str = "instance_ledger";
    const MAX_KEY_BYTES: usize = MAX_INSTANCE_KEY_BYTES;
    const MAX_VALUE_BYTES: usize = 660;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for (k, rec) in &self.records {
            let v = rec.encode();
            h.update((k.len() as u16).to_le_bytes());
            h.update(k.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 5. LoginLedger (O102-1)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginRecord {
    pub principal: Id,
    pub session_id: Id,
    pub expires_at_ns: i64,
    pub state_tag: u8,
    pub version: u64,
}

impl LoginRecord {
    pub fn key_bytes(principal: Id, session_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(32);
        k.extend_from_slice(principal.as_bytes());
        k.extend_from_slice(session_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(49);
        out.extend_from_slice(self.principal.as_bytes());
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        out.push(self.state_tag);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<LoginRecord, CommandError> {
        let mut pos = 0usize;
        let rec = LoginRecord {
            principal: read_id(src, &mut pos)?,
            session_id: read_id(src, &mut pos)?,
            expires_at_ns: read_i64(src, &mut pos)?,
            state_tag: read_u8(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoginLedger {
    records: BTreeMap<(Id, Id), LoginRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl LoginLedger {
    pub fn get(&self, principal: Id, session_id: Id) -> Option<&LoginRecord> {
        self.records.get(&(principal, session_id))
    }

    pub fn version(&self, principal: Id, session_id: Id) -> u64 {
        self.records
            .get(&(principal, session_id))
            .map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(Id, Id), &LoginRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: LoginRecord) -> (Vec<u8>, Vec<u8>) {
        let k = LoginRecord::key_bytes(rec.principal, rec.session_id);
        let v = rec.encode();
        self.records.insert((rec.principal, rec.session_id), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: LoginRecord) {
        self.records.insert((rec.principal, rec.session_id), rec);
    }

    pub(crate) fn prune_expired(&mut self, cutoff_ns: i64) -> Vec<Vec<u8>> {
        let dead: Vec<(Id, Id)> = self
            .records
            .iter()
            .filter(|(_, r)| r.expires_at_ns <= cutoff_ns)
            .map(|(&k, _)| k)
            .collect();
        let mut deleted = Vec::with_capacity(dead.len());
        for (p, s) in dead {
            self.records.remove(&(p, s));
            let k = LoginRecord::key_bytes(p, s);
            self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
            self.touched_keys += 1;
            deleted.push(k);
        }
        deleted
    }
}

impl LedgerTable for LoginLedger {
    const NAME: &'static str = "login_ledger";
    const MAX_KEY_BYTES: usize = 32;
    const MAX_VALUE_BYTES: usize = 64;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for ((p, s), rec) in &self.records {
            let v = rec.encode();
            h.update(p.as_bytes());
            h.update(s.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 6. LayoutLedger (PR-9 layout-intent per-record table, C05-20)
// ------------------------------------------------------------------------------------------------

/// Per-record control layout table wrapping [`LayoutTable`] plus entity-level versions for
/// `Node(node_id)` and `GroupLayout(group)` preconditions (`C05-20`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutLedger {
    table: Option<LayoutTable>,
    node_versions: BTreeMap<NodeId, u64>,
    group_versions: BTreeMap<GroupKind, u64>,
    bytes_written: u64,
    touched_keys: usize,
}

impl LayoutLedger {
    pub fn with_table(table: LayoutTable) -> LayoutLedger {
        LayoutLedger {
            table: Some(table),
            node_versions: BTreeMap::new(),
            group_versions: BTreeMap::new(),
            bytes_written: 0,
            touched_keys: 0,
        }
    }

    pub fn maybe_table(&self) -> Option<&LayoutTable> {
        self.table.as_ref()
    }

    pub fn table(&self) -> &LayoutTable {
        self.table
            .as_ref()
            .expect("layout table bootstrapped in LayoutLedger")
    }

    pub(crate) fn table_mut(&mut self) -> Option<&mut LayoutTable> {
        self.table.as_mut()
    }

    pub fn node_version(&self, node_id: NodeId) -> u64 {
        self.node_versions.get(&node_id).copied().unwrap_or(0)
    }

    pub fn group_version(&self, group: GroupKind) -> u64 {
        self.group_versions.get(&group).copied().unwrap_or(0)
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn bump_node_version(&mut self, node_id: NodeId) -> u64 {
        let entry = self.node_versions.entry(node_id).or_insert(0);
        *entry += 1;
        self.touched_keys += 1;
        *entry
    }

    pub(crate) fn remove_node_version(&mut self, node_id: NodeId) {
        self.node_versions.remove(&node_id);
        self.touched_keys += 1;
        self.bytes_written = self.bytes_written.saturating_add(9);
    }

    pub(crate) fn bump_group_version(&mut self, group: GroupKind) -> u64 {
        let entry = self.group_versions.entry(group).or_insert(0);
        *entry += 1;
        self.touched_keys += 1;
        *entry
    }

    /// Encodes all per-record layout keys for persistence / snapshotting (each key+value strictly
    /// bounded below [`LayoutLedger::MAX_VALUE_BYTES`]).
    pub fn encode_all_records(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        if let Some(t) = &self.table {
            // Header meta record (key tag 0): next_raft_id + table_revision
            let mut meta_val = Vec::with_capacity(16);
            meta_val.extend_from_slice(&t.next_raft_id().to_le_bytes());
            meta_val.extend_from_slice(&t.table_revision().to_le_bytes());
            out.push((vec![0u8], meta_val));

            // Per-node records (key tag 1 + node_id BE)
            for (nid, node) in t.nodes() {
                let mut k = Vec::with_capacity(9);
                k.push(1);
                k.extend_from_slice(&nid.to_be_bytes());
                let mut v = Vec::with_capacity(64);
                v.extend_from_slice(&node.node_id.to_le_bytes());
                v.extend_from_slice(&node.incarnation.to_le_bytes());
                push_str(&mut v, &node.failure_domain);
                push_str(&mut v, &node.storage_identity);
                v.extend_from_slice(&node.format_version.to_le_bytes());
                v.extend_from_slice(&node.layout_version.to_le_bytes());
                v.push(u8::from(node.drained));
                v.push(u8::from(node.healthy));
                v.extend_from_slice(&self.node_version(*nid).to_le_bytes());
                out.push((k, v));
            }

            // Per-group records (key tag 2 + group_id BE)
            for (gk, gl) in t.groups() {
                let mut k = Vec::with_capacity(9);
                k.push(2);
                k.extend_from_slice(&gk.group_id().to_be_bytes());
                let mut v = Vec::with_capacity(128);
                v.extend_from_slice(&gl.layout_revision.to_le_bytes());
                v.extend_from_slice(&self.group_version(*gk).to_le_bytes());
                v.push(gl.intent_voters.len() as u8);
                for &nid in &gl.intent_voters {
                    v.extend_from_slice(&nid.to_le_bytes());
                }
                v.push(gl.applied_voters.len() as u8);
                for m in &gl.applied_voters {
                    v.extend_from_slice(&m.raft_id.to_le_bytes());
                    v.extend_from_slice(&m.node_id.to_le_bytes());
                    v.extend_from_slice(&m.incarnation.to_le_bytes());
                }
                v.push(gl.bootstrapping_learners.len() as u8);
                for l in &gl.bootstrapping_learners {
                    v.extend_from_slice(&l.raft_id.to_le_bytes());
                    v.extend_from_slice(&l.node_id.to_le_bytes());
                    v.extend_from_slice(&l.incarnation.to_le_bytes());
                }
                out.push((k, v));
            }

            // Per-allocated-raft-id records (key tag 3 + raft_id BE)
            for (&rid, &(nid, inc, gk)) in t.allocated_raft_ids() {
                let mut k = Vec::with_capacity(9);
                k.push(3);
                k.extend_from_slice(&rid.to_be_bytes());
                let mut v = Vec::with_capacity(25);
                v.extend_from_slice(&nid.to_le_bytes());
                v.extend_from_slice(&inc.to_le_bytes());
                v.extend_from_slice(&gk.group_id().to_le_bytes());
                v.push(u8::from(t.is_raft_id_retired(rid)));
                out.push((k, v));
            }
        }
        out
    }

    pub(crate) fn encode_node_record(&mut self, node_id: NodeId) -> Option<(Vec<u8>, Vec<u8>)> {
        let t = self.table.as_ref()?;
        let node = t.nodes().get(&node_id)?;
        let mut k = Vec::with_capacity(9);
        k.push(1);
        k.extend_from_slice(&node_id.to_be_bytes());
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&node.node_id.to_le_bytes());
        v.extend_from_slice(&node.incarnation.to_le_bytes());
        push_str(&mut v, &node.failure_domain);
        push_str(&mut v, &node.storage_identity);
        v.extend_from_slice(&node.format_version.to_le_bytes());
        v.extend_from_slice(&node.layout_version.to_le_bytes());
        v.push(u8::from(node.drained));
        v.push(u8::from(node.healthy));
        v.extend_from_slice(&self.node_version(node_id).to_le_bytes());
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        Some((k, v))
    }

    pub(crate) fn encode_group_record(&mut self, group: GroupKind) -> Option<(Vec<u8>, Vec<u8>)> {
        let t = self.table.as_ref()?;
        let gl = t.group(group)?;
        let mut k = Vec::with_capacity(9);
        k.push(2);
        k.extend_from_slice(&group.group_id().to_be_bytes());
        let mut v = Vec::with_capacity(128);
        v.extend_from_slice(&gl.layout_revision.to_le_bytes());
        v.extend_from_slice(&self.group_version(group).to_le_bytes());
        v.push(gl.intent_voters.len() as u8);
        for &nid in &gl.intent_voters {
            v.extend_from_slice(&nid.to_le_bytes());
        }
        v.push(gl.applied_voters.len() as u8);
        for m in &gl.applied_voters {
            v.extend_from_slice(&m.raft_id.to_le_bytes());
            v.extend_from_slice(&m.node_id.to_le_bytes());
            v.extend_from_slice(&m.incarnation.to_le_bytes());
        }
        v.push(gl.bootstrapping_learners.len() as u8);
        for l in &gl.bootstrapping_learners {
            v.extend_from_slice(&l.raft_id.to_le_bytes());
            v.extend_from_slice(&l.node_id.to_le_bytes());
            v.extend_from_slice(&l.incarnation.to_le_bytes());
        }
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        Some((k, v))
    }

    pub(crate) fn encode_meta_record(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        let t = self.table.as_ref()?;
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&t.next_raft_id().to_le_bytes());
        v.extend_from_slice(&t.table_revision().to_le_bytes());
        self.bytes_written = self.bytes_written.saturating_add((1 + v.len()) as u64);
        Some((vec![0u8], v))
    }

    pub(crate) fn encode_raft_id_record(
        &mut self,
        raft_id: crate::layout::RaftId,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let t = self.table.as_ref()?;
        let &(nid, inc, gk) = t.allocated_raft_ids().get(&raft_id)?;
        let mut k = Vec::with_capacity(9);
        k.push(3);
        k.extend_from_slice(&raft_id.to_be_bytes());
        let mut v = Vec::with_capacity(25);
        v.extend_from_slice(&nid.to_le_bytes());
        v.extend_from_slice(&inc.to_le_bytes());
        v.extend_from_slice(&gk.group_id().to_le_bytes());
        v.push(u8::from(t.is_raft_id_retired(raft_id)));
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        Some((k, v))
    }

    pub(crate) fn node_key(node_id: NodeId) -> Vec<u8> {
        let mut k = Vec::with_capacity(9);
        k.push(1);
        k.extend_from_slice(&node_id.to_be_bytes());
        k
    }

    pub(crate) fn restore_from_records(
        rows: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<LayoutLedger, CommandError> {
        if rows.is_empty() {
            return Ok(LayoutLedger::default());
        }
        let mut saw_meta = false;
        let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
        let mut next_raft_id = 1u64;
        let mut table_revision = 1u64;
        let mut nodes = BTreeMap::new();
        let mut node_versions = BTreeMap::new();
        let mut groups = BTreeMap::new();
        let mut group_versions = BTreeMap::new();
        let mut allocated = BTreeMap::new();
        let mut retired = BTreeSet::new();

        for (k, v) in rows {
            if k.is_empty() {
                return Err(CommandError::InvalidField("empty layout key"));
            }
            if !seen_keys.insert(k.as_slice()) {
                return Err(CommandError::InvalidField("duplicate layout key"));
            }
            let mut pos = 0usize;
            match k[0] {
                0 => {
                    if k.len() != 1 {
                        return Err(CommandError::InvalidField("layout meta key len"));
                    }
                    saw_meta = true;
                    next_raft_id = read_u64(v, &mut pos)?;
                    table_revision = read_u64(v, &mut pos)?;
                }
                1 => {
                    if k.len() != 9 {
                        return Err(CommandError::InvalidField("layout node key len"));
                    }
                    let key_node_id = u64::from_be_bytes(k[1..9].try_into().expect("8 bytes"));
                    let node_id = read_u64(v, &mut pos)?;
                    if node_id != key_node_id {
                        return Err(CommandError::InvalidField("layout node key mismatch"));
                    }
                    let incarnation = read_u64(v, &mut pos)?;
                    let failure_domain = read_str(v, &mut pos, 128, "failure_domain")?;
                    let storage_identity = read_str(v, &mut pos, 128, "storage_identity")?;
                    let format_version = read_u16(v, &mut pos)?;
                    let layout_version = read_u16(v, &mut pos)?;
                    let drained = read_bool(v, &mut pos)?;
                    let healthy = read_bool(v, &mut pos)?;
                    let ver = read_u64(v, &mut pos)?;
                    nodes.insert(
                        node_id,
                        crate::layout::NodeRecord {
                            node_id,
                            incarnation,
                            failure_domain,
                            storage_identity,
                            format_version,
                            layout_version,
                            drained,
                            healthy,
                        },
                    );
                    if ver > 0 {
                        node_versions.insert(node_id, ver);
                    }
                }
                2 => {
                    if k.len() != 9 {
                        return Err(CommandError::InvalidField("layout group key len"));
                    }
                    let gid = u64::from_be_bytes(k[1..9].try_into().expect("8 bytes"));
                    let gk = GroupKind::from_group_id(gid)
                        .ok_or(CommandError::InvalidField("group_id"))?;
                    let layout_revision = read_u64(v, &mut pos)?;
                    let ver = read_u64(v, &mut pos)?;
                    let intent_len = read_u8(v, &mut pos)? as usize;
                    let mut intent_voters = Vec::with_capacity(intent_len);
                    for _ in 0..intent_len {
                        intent_voters.push(read_u64(v, &mut pos)?);
                    }
                    let applied_len = read_u8(v, &mut pos)? as usize;
                    let mut applied_voters = Vec::with_capacity(applied_len);
                    for _ in 0..applied_len {
                        applied_voters.push(crate::layout::MemberAllocation {
                            raft_id: read_u64(v, &mut pos)?,
                            node_id: read_u64(v, &mut pos)?,
                            incarnation: read_u64(v, &mut pos)?,
                        });
                    }
                    let learner_len = read_u8(v, &mut pos)? as usize;
                    let mut bootstrapping_learners = Vec::with_capacity(learner_len);
                    for _ in 0..learner_len {
                        bootstrapping_learners.push(crate::layout::MemberAllocation {
                            raft_id: read_u64(v, &mut pos)?,
                            node_id: read_u64(v, &mut pos)?,
                            incarnation: read_u64(v, &mut pos)?,
                        });
                    }
                    groups.insert(
                        gk,
                        crate::layout::GroupLayout {
                            group: gk,
                            intent_voters,
                            applied_voters,
                            bootstrapping_learners,
                            layout_revision,
                        },
                    );
                    if ver > 0 {
                        group_versions.insert(gk, ver);
                    }
                }
                3 => {
                    if k.len() != 9 {
                        return Err(CommandError::InvalidField("layout raft_id key len"));
                    }
                    let rid = u64::from_be_bytes(k[1..9].try_into().expect("8 bytes"));
                    let nid = read_u64(v, &mut pos)?;
                    let inc = read_u64(v, &mut pos)?;
                    let gid = read_u64(v, &mut pos)?;
                    let is_retired = read_bool(v, &mut pos)?;
                    let gk = GroupKind::from_group_id(gid)
                        .ok_or(CommandError::InvalidField("group_id"))?;
                    allocated.insert(rid, (nid, inc, gk));
                    if is_retired {
                        retired.insert(rid);
                    }
                }
                _ => return Err(CommandError::InvalidField("unknown layout record tag")),
            }
            if pos != v.len() {
                return Err(CommandError::TrailingBytes);
            }
        }
        if !saw_meta {
            return Err(CommandError::InvalidField("missing layout meta record"));
        }

        let table = LayoutTable::from_parts(
            next_raft_id,
            nodes,
            allocated,
            retired,
            groups,
            table_revision,
        )
        .map_err(|_| CommandError::InvalidField("layout_invariants"))?;
        Ok(LayoutLedger {
            table: Some(table),
            node_versions,
            group_versions,
            bytes_written: 0,
            touched_keys: 0,
        })
    }
}

impl LedgerTable for LayoutLedger {
    const NAME: &'static str = "layout_ledger";
    const MAX_KEY_BYTES: usize = 16;
    const MAX_VALUE_BYTES: usize = 512;

    fn record_count(&self) -> usize {
        self.table.as_ref().map_or(0, |t| {
            1 + t.nodes().len() + t.groups().len() + t.allocated_raft_ids().len()
        })
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        let rows = self.encode_all_records();
        h.update((rows.len() as u64).to_le_bytes());
        for (k, v) in rows {
            h.update((k.len() as u16).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 7. AuthorityLedger (PR-5 policy epoch, closing scopes, tombstones/barriers, D4-8)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgAuthorityRecord {
    pub org: Id,
    pub policy_epoch: u64,
    pub closing: bool,
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectAuthorityRecord {
    pub org: Id,
    pub project: Id,
    pub closing: bool,
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityBarrierRecord {
    pub org: Id,
    pub project: Option<Id>,
    pub barrier_epoch: u64,
    pub tombstone: bool,
    pub control_index: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorityLedger {
    orgs: BTreeMap<Id, OrgAuthorityRecord>,
    projects: BTreeMap<(Id, Id), ProjectAuthorityRecord>,
    barriers: BTreeMap<(Id, Option<Id>), AuthorityBarrierRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl AuthorityLedger {
    pub fn org(&self, org: Id) -> Option<&OrgAuthorityRecord> {
        self.orgs.get(&org)
    }

    pub fn org_version(&self, org: Id) -> u64 {
        self.orgs.get(&org).map_or(0, |r| r.version)
    }

    pub fn project_version(&self, org: Id, project: Id) -> u64 {
        self.projects.get(&(org, project)).map_or(0, |r| r.version)
    }

    pub fn orgs(&self) -> &BTreeMap<Id, OrgAuthorityRecord> {
        &self.orgs
    }

    pub fn projects(&self) -> &BTreeMap<(Id, Id), ProjectAuthorityRecord> {
        &self.projects
    }

    pub fn barriers(&self) -> &BTreeMap<(Id, Option<Id>), AuthorityBarrierRecord> {
        &self.barriers
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put_org(&mut self, rec: OrgAuthorityRecord) -> (Vec<u8>, Vec<u8>) {
        let mut k = Vec::with_capacity(17);
        k.push(1);
        k.extend_from_slice(rec.org.as_bytes());
        let mut v = Vec::with_capacity(33);
        v.extend_from_slice(rec.org.as_bytes());
        v.extend_from_slice(&rec.policy_epoch.to_le_bytes());
        v.push(u8::from(rec.closing));
        v.extend_from_slice(&rec.version.to_le_bytes());
        self.orgs.insert(rec.org, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn put_project(&mut self, rec: ProjectAuthorityRecord) -> (Vec<u8>, Vec<u8>) {
        let mut k = Vec::with_capacity(33);
        k.push(2);
        k.extend_from_slice(rec.org.as_bytes());
        k.extend_from_slice(rec.project.as_bytes());
        let mut v = Vec::with_capacity(41);
        v.extend_from_slice(rec.org.as_bytes());
        v.extend_from_slice(rec.project.as_bytes());
        v.push(u8::from(rec.closing));
        v.extend_from_slice(&rec.version.to_le_bytes());
        self.projects.insert((rec.org, rec.project), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn put_barrier(&mut self, rec: AuthorityBarrierRecord) -> (Vec<u8>, Vec<u8>) {
        let mut k = Vec::with_capacity(34);
        k.push(3);
        k.extend_from_slice(rec.org.as_bytes());
        match rec.project {
            Some(p) => {
                k.push(1);
                k.extend_from_slice(p.as_bytes());
            }
            None => k.push(0),
        }
        let mut v = Vec::with_capacity(50);
        v.extend_from_slice(rec.org.as_bytes());
        match rec.project {
            Some(p) => {
                v.push(1);
                v.extend_from_slice(p.as_bytes());
            }
            None => v.push(0),
        }
        v.extend_from_slice(&rec.barrier_epoch.to_le_bytes());
        v.push(u8::from(rec.tombstone));
        v.extend_from_slice(&rec.control_index.to_le_bytes());
        self.barriers.insert((rec.org, rec.project), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub fn encode_all_records(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        for rec in self.orgs.values() {
            let mut k = Vec::with_capacity(17);
            k.push(1);
            k.extend_from_slice(rec.org.as_bytes());
            let mut v = Vec::with_capacity(33);
            v.extend_from_slice(rec.org.as_bytes());
            v.extend_from_slice(&rec.policy_epoch.to_le_bytes());
            v.push(u8::from(rec.closing));
            v.extend_from_slice(&rec.version.to_le_bytes());
            out.push((k, v));
        }
        for rec in self.projects.values() {
            let mut k = Vec::with_capacity(33);
            k.push(2);
            k.extend_from_slice(rec.org.as_bytes());
            k.extend_from_slice(rec.project.as_bytes());
            let mut v = Vec::with_capacity(41);
            v.extend_from_slice(rec.org.as_bytes());
            v.extend_from_slice(rec.project.as_bytes());
            v.push(u8::from(rec.closing));
            v.extend_from_slice(&rec.version.to_le_bytes());
            out.push((k, v));
        }
        for rec in self.barriers.values() {
            let mut k = Vec::with_capacity(34);
            k.push(3);
            k.extend_from_slice(rec.org.as_bytes());
            match rec.project {
                Some(p) => {
                    k.push(1);
                    k.extend_from_slice(p.as_bytes());
                }
                None => k.push(0),
            }
            let mut v = Vec::with_capacity(50);
            v.extend_from_slice(rec.org.as_bytes());
            match rec.project {
                Some(p) => {
                    v.push(1);
                    v.extend_from_slice(p.as_bytes());
                }
                None => v.push(0),
            }
            v.extend_from_slice(&rec.barrier_epoch.to_le_bytes());
            v.push(u8::from(rec.tombstone));
            v.extend_from_slice(&rec.control_index.to_le_bytes());
            out.push((k, v));
        }
        out
    }

    pub(crate) fn load_row(&mut self, k: &[u8], v: &[u8]) -> Result<(), CommandError> {
        if k.is_empty() {
            return Err(CommandError::InvalidField("empty authority key"));
        }
        let mut pos = 0usize;
        match k[0] {
            1 => {
                let rec = OrgAuthorityRecord {
                    org: read_id(v, &mut pos)?,
                    policy_epoch: read_u64(v, &mut pos)?,
                    closing: read_bool(v, &mut pos)?,
                    version: read_u64(v, &mut pos)?,
                };
                if k.len() != 17 || k[1..17] != *rec.org.as_bytes() {
                    return Err(CommandError::InvalidField("authority org key mismatch"));
                }
                self.orgs.insert(rec.org, rec);
            }
            2 => {
                let rec = ProjectAuthorityRecord {
                    org: read_id(v, &mut pos)?,
                    project: read_id(v, &mut pos)?,
                    closing: read_bool(v, &mut pos)?,
                    version: read_u64(v, &mut pos)?,
                };
                if k.len() != 33
                    || k[1..17] != *rec.org.as_bytes()
                    || k[17..33] != *rec.project.as_bytes()
                {
                    return Err(CommandError::InvalidField("authority project key mismatch"));
                }
                self.projects.insert((rec.org, rec.project), rec);
            }
            3 => {
                let org = read_id(v, &mut pos)?;
                let has_p = read_bool(v, &mut pos)?;
                let project = if has_p {
                    Some(read_id(v, &mut pos)?)
                } else {
                    None
                };
                let barrier_epoch = read_u64(v, &mut pos)?;
                let tombstone = read_bool(v, &mut pos)?;
                let control_index = read_u64(v, &mut pos)?;
                let key_ok = match project {
                    Some(p) => {
                        k.len() == 34
                            && k[1..17] == *org.as_bytes()
                            && k[17] == 1
                            && k[18..34] == *p.as_bytes()
                    }
                    None => k.len() == 18 && k[1..17] == *org.as_bytes() && k[17] == 0,
                };
                if !key_ok {
                    return Err(CommandError::InvalidField("authority barrier key mismatch"));
                }
                self.barriers.insert(
                    (org, project),
                    AuthorityBarrierRecord {
                        org,
                        project,
                        barrier_epoch,
                        tombstone,
                        control_index,
                    },
                );
            }
            _ => return Err(CommandError::InvalidField("unknown authority key tag")),
        }
        if pos != v.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(())
    }
}

impl LedgerTable for AuthorityLedger {
    const NAME: &'static str = "authority_ledger";
    const MAX_KEY_BYTES: usize = 34;
    const MAX_VALUE_BYTES: usize = 64;

    fn record_count(&self) -> usize {
        self.orgs.len() + self.projects.len() + self.barriers.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        let rows = self.encode_all_records();
        h.update((rows.len() as u64).to_le_bytes());
        for (k, v) in rows {
            h.update((k.len() as u16).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 8. OutboxLedger
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboxLedger {
    records: BTreeMap<u64, OutboxRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl OutboxLedger {
    pub fn iter(&self) -> impl Iterator<Item = (&u64, &OutboxRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: OutboxRecord) -> (Vec<u8>, Vec<u8>) {
        let k = rec.seq.to_be_bytes().to_vec();
        let v = rec.encode();
        self.records.insert(rec.seq, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: OutboxRecord) {
        self.records.insert(rec.seq, rec);
    }
}

impl LedgerTable for OutboxLedger {
    const NAME: &'static str = "outbox_ledger";
    const MAX_KEY_BYTES: usize = 8;
    const MAX_VALUE_BYTES: usize = 256;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for (seq, rec) in &self.records {
            let v = rec.encode();
            h.update(seq.to_be_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 9. PlanLedger (per-record plan table for I-ctl-3 / O85-1)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanRecord {
    pub org: Id,
    pub plan_id: Id,
    pub payload_hash: [u8; 32],
    pub cost_units: u64,
    pub version: u64,
}

impl PlanRecord {
    pub fn key_bytes(org: Id, plan_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(32);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(plan_id.as_bytes());
        k
    }

    pub fn decode_key(key: &[u8]) -> Result<(Id, Id), CommandError> {
        let mut pos = 0usize;
        let org = read_id(key, &mut pos)?;
        let plan_id = read_id(key, &mut pos)?;
        if pos != key.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok((org, plan_id))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&self.payload_hash);
        out.extend_from_slice(&self.cost_units.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode_with_key(org: Id, plan_id: Id, src: &[u8]) -> Result<PlanRecord, CommandError> {
        if src.len() != 48 {
            return Err(CommandError::Truncated);
        }
        let mut payload_hash = [0u8; 32];
        payload_hash.copy_from_slice(&src[0..32]);
        let mut pos = 32usize;
        let cost_units = read_u64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        Ok(PlanRecord {
            org,
            plan_id,
            payload_hash,
            cost_units,
            version,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanLedger {
    records: BTreeMap<(Id, Id), PlanRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl PlanLedger {
    pub(crate) fn scrub_scopes(&mut self, erased_orgs: &BTreeSet<Id>) -> usize {
        let before = self.records.len();
        self.records
            .retain(|&(org, _), _| !erased_orgs.contains(&org));
        before - self.records.len()
    }

    pub fn get(&self, org: Id, plan_id: Id) -> Option<&PlanRecord> {
        self.records.get(&(org, plan_id))
    }

    pub fn version(&self, org: Id, plan_id: Id) -> u64 {
        self.records.get(&(org, plan_id)).map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(Id, Id), &PlanRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: PlanRecord) -> (Vec<u8>, Vec<u8>) {
        let k = PlanRecord::key_bytes(rec.org, rec.plan_id);
        let v = rec.encode();
        self.records.insert((rec.org, rec.plan_id), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: PlanRecord) {
        self.records.insert((rec.org, rec.plan_id), rec);
    }
}

impl LedgerTable for PlanLedger {
    const NAME: &'static str = "plan_ledger";
    const MAX_KEY_BYTES: usize = 32;
    const MAX_VALUE_BYTES: usize = 64;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for ((org, pid), rec) in &self.records {
            let v = rec.encode();
            h.update(org.as_bytes());
            h.update(pid.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

// ------------------------------------------------------------------------------------------------
// 10. EvaluationLedger (per-record rule evaluation table for I-ctl-3 / O85-1)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluationRecord {
    pub org: Id,
    pub rule_id: Id,
    pub eval_at_ns: i64,
    pub state_tag: u8,
    pub value_bits: u64,
    pub version: u64,
}

impl EvaluationRecord {
    pub fn key_bytes(org: Id, rule_id: Id, eval_at_ns: i64) -> Vec<u8> {
        let mut k = Vec::with_capacity(40);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(rule_id.as_bytes());
        k.extend_from_slice(&eval_at_ns.to_be_bytes());
        k
    }

    pub fn decode_key(key: &[u8]) -> Result<(Id, Id, i64), CommandError> {
        let mut pos = 0usize;
        let org = read_id(key, &mut pos)?;
        let rule_id = read_id(key, &mut pos)?;
        if pos + 8 != key.len() {
            return Err(CommandError::Truncated);
        }
        let eval_at_ns = i64::from_be_bytes(key[pos..pos + 8].try_into().expect("8 bytes"));
        Ok((org, rule_id, eval_at_ns))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(17);
        out.push(self.state_tag);
        out.extend_from_slice(&self.value_bits.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode_with_key(
        org: Id,
        rule_id: Id,
        eval_at_ns: i64,
        src: &[u8],
    ) -> Result<EvaluationRecord, CommandError> {
        if src.len() != 17 {
            return Err(CommandError::Truncated);
        }
        let mut pos = 0usize;
        let state_tag = read_u8(src, &mut pos)?;
        let value_bits = read_u64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        Ok(EvaluationRecord {
            org,
            rule_id,
            eval_at_ns,
            state_tag,
            value_bits,
            version,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluationLedger {
    records: BTreeMap<(Id, Id, i64), EvaluationRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl EvaluationLedger {
    pub(crate) fn scrub_scopes(&mut self, erased_orgs: &BTreeSet<Id>) -> usize {
        let before = self.records.len();
        self.records
            .retain(|&(org, _, _), _| !erased_orgs.contains(&org));
        before - self.records.len()
    }

    pub fn get(&self, org: Id, rule_id: Id, eval_at_ns: i64) -> Option<&EvaluationRecord> {
        self.records.get(&(org, rule_id, eval_at_ns))
    }

    pub fn version(&self, org: Id, rule_id: Id, eval_at_ns: i64) -> u64 {
        self.records
            .get(&(org, rule_id, eval_at_ns))
            .map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(Id, Id, i64), &EvaluationRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: EvaluationRecord) -> (Vec<u8>, Vec<u8>) {
        let k = EvaluationRecord::key_bytes(rec.org, rec.rule_id, rec.eval_at_ns);
        let v = rec.encode();
        self.records
            .insert((rec.org, rec.rule_id, rec.eval_at_ns), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: EvaluationRecord) {
        self.records
            .insert((rec.org, rec.rule_id, rec.eval_at_ns), rec);
    }
}

impl LedgerTable for EvaluationLedger {
    const NAME: &'static str = "evaluation_ledger";
    const MAX_KEY_BYTES: usize = 40;
    const MAX_VALUE_BYTES: usize = 32;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for ((org, rid, ts), rec) in &self.records {
            let v = rec.encode();
            h.update(org.as_bytes());
            h.update(rid.as_bytes());
            h.update(ts.to_be_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
