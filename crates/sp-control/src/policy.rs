//! Source policy ledger, cap derivation/tightening, and policy-epoch advancement (`plan2` Task 2.18).
//!
//! Enforces obligations `C12-3`, `C12-12`, `C12-16`, `P-ingest-12`, and `O82-1`.
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::command::{CommandError, read_id, read_u8, read_u64};
use crate::table::LedgerTable;

/// Persisted source capture policy record in [`PolicyLedger`] (`C12-3`, `C12-12`, `C12-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourcePolicyRecord {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub policy_epoch: u64,
    pub policy_revision: u64,
    pub policy_hash: [u8; 32],
    pub tier: u8,
    pub byte_cap: u64,
    pub series_cap: u64,
    pub field_cap: u64,
    pub version: u64,
}

impl SourcePolicyRecord {
    pub fn key_bytes(org: Id, project: Id, source: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(48);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(source.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(136);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(&self.policy_epoch.to_le_bytes());
        out.extend_from_slice(&self.policy_revision.to_le_bytes());
        out.extend_from_slice(&self.policy_hash);
        out.push(self.tier);
        out.extend_from_slice(&self.byte_cap.to_le_bytes());
        out.extend_from_slice(&self.series_cap.to_le_bytes());
        out.extend_from_slice(&self.field_cap.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<SourcePolicyRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let source = read_id(src, &mut pos)?;
        let policy_epoch = read_u64(src, &mut pos)?;
        let policy_revision = read_u64(src, &mut pos)?;
        if pos + 32 > src.len() {
            return Err(CommandError::Truncated);
        }
        let mut policy_hash = [0u8; 32];
        policy_hash.copy_from_slice(&src[pos..pos + 32]);
        pos += 32;
        let tier = read_u8(src, &mut pos)?;
        let byte_cap = read_u64(src, &mut pos)?;
        let series_cap = read_u64(src, &mut pos)?;
        let field_cap = read_u64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(SourcePolicyRecord {
            org,
            project,
            source,
            policy_epoch,
            policy_revision,
            policy_hash,
            tier,
            byte_cap,
            series_cap,
            field_cap,
            version,
        })
    }
}

/// Per-record source policy table behind [`LedgerTable`] (`C12-3`, `O82-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyLedger {
    records: BTreeMap<(Id, Id, Id), SourcePolicyRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl PolicyLedger {
    pub fn get(&self, org: Id, project: Id, source: Id) -> Option<&SourcePolicyRecord> {
        self.records.get(&(org, project, source))
    }

    pub fn version(&self, org: Id, project: Id, source: Id) -> u64 {
        self.records
            .get(&(org, project, source))
            .map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(Id, Id, Id), &SourcePolicyRecord)> {
        self.records.iter()
    }

    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &std::collections::BTreeSet<Id>,
        erased_projects: &std::collections::BTreeSet<(Id, Id)>,
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|&(org, proj, _), _| {
            !erased_orgs.contains(&org) && !erased_projects.contains(&(org, proj))
        });
        before - self.records.len()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: SourcePolicyRecord) -> (Vec<u8>, Vec<u8>) {
        let k = SourcePolicyRecord::key_bytes(rec.org, rec.project, rec.source);
        let v = rec.encode();
        self.records.insert((rec.org, rec.project, rec.source), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: SourcePolicyRecord) {
        self.records.insert((rec.org, rec.project, rec.source), rec);
    }
}

impl LedgerTable for PolicyLedger {
    const NAME: &'static str = "policy_ledger";
    const MAX_KEY_BYTES: usize = 48;
    const MAX_VALUE_BYTES: usize = 160;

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
        for ((o, p, s), rec) in &self.records {
            let v = rec.encode();
            h.update(o.as_bytes());
            h.update(p.as_bytes());
            h.update(s.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
