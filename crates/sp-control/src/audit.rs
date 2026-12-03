//! Append-only per-record audit delta ledger (`plan2` Task 2.18; obligations `O49-1`, `C05-21`).
//!
//! Each elevated read audit or audited administrative/quota action appends ONE new per-record
//! delta keyed by its strictly monotonic `seq` without rewriting any prior audit record or whole
//! state.
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::command::{CommandError, push_str, read_i64, read_id, read_str, read_u8, read_u64};
use crate::table::LedgerTable;

/// Maximum UTF-8 byte length of an audit reason string (D45 / D86).
pub const MAX_AUDIT_REASON_BYTES: usize = 64;

/// Closed action kinds recorded in the append-only [`AuditLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditAction {
    ElevatedRead = 1,
    QuotaChange = 2,
    PolicyChange = 3,
    ScopeDeletion = 4,
    CancelReservation = 5,
}

impl AuditAction {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<AuditAction> {
        match code {
            1 => Some(AuditAction::ElevatedRead),
            2 => Some(AuditAction::QuotaChange),
            3 => Some(AuditAction::PolicyChange),
            4 => Some(AuditAction::ScopeDeletion),
            5 => Some(AuditAction::CancelReservation),
            _ => None,
        }
    }
}

/// One append-only per-record audit delta (`O49-1`, `C05-21`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub audit_id: Id,
    pub principal: Id,
    pub org: Id,
    pub action: AuditAction,
    pub target_id: Id,
    pub policy_epoch: u64,
    pub outcome_code: u8,
    pub request_id: Id,
    pub at_ns: i64,
    pub reason: String,
}

impl AuditRecord {
    pub fn key_bytes(seq: u64) -> Vec<u8> {
        seq.to_be_bytes().to_vec()
    }

    pub fn encode(&self) -> Result<Vec<u8>, CommandError> {
        if self.reason.len() > MAX_AUDIT_REASON_BYTES {
            return Err(CommandError::Oversized {
                kind: "audit_reason",
                len: self.reason.len(),
                limit: MAX_AUDIT_REASON_BYTES,
            });
        }
        let mut out = Vec::with_capacity(96 + self.reason.len());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(self.audit_id.as_bytes());
        out.extend_from_slice(self.principal.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        out.push(self.action.code());
        out.extend_from_slice(self.target_id.as_bytes());
        out.extend_from_slice(&self.policy_epoch.to_le_bytes());
        out.push(self.outcome_code);
        out.extend_from_slice(self.request_id.as_bytes());
        out.extend_from_slice(&self.at_ns.to_le_bytes());
        push_str(&mut out, &self.reason);
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<AuditRecord, CommandError> {
        let mut pos = 0usize;
        let seq = read_u64(src, &mut pos)?;
        let audit_id = read_id(src, &mut pos)?;
        let principal = read_id(src, &mut pos)?;
        let org = read_id(src, &mut pos)?;
        let action = AuditAction::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("audit_action"))?;
        let target_id = read_id(src, &mut pos)?;
        let policy_epoch = read_u64(src, &mut pos)?;
        let outcome_code = read_u8(src, &mut pos)?;
        let request_id = read_id(src, &mut pos)?;
        let at_ns = read_i64(src, &mut pos)?;
        let reason = read_str(src, &mut pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(AuditRecord {
            seq,
            audit_id,
            principal,
            org,
            action,
            target_id,
            policy_epoch,
            outcome_code,
            request_id,
            at_ns,
            reason,
        })
    }
}

/// Append-only per-record audit ledger behind [`LedgerTable`] (`O49-1`, D85, D86).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditLedger {
    records: BTreeMap<u64, AuditRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl AuditLedger {
    pub fn get(&self, seq: u64) -> Option<&AuditRecord> {
        self.records.get(&seq)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u64, &AuditRecord)> {
        self.records.iter()
    }

    pub fn next_seq(&self) -> u64 {
        self.records
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .saturating_add(1)
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn append(&mut self, rec: AuditRecord) -> Result<(Vec<u8>, Vec<u8>), CommandError> {
        let k = AuditRecord::key_bytes(rec.seq);
        let v = rec.encode()?;
        self.records.insert(rec.seq, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        Ok((k, v))
    }

    pub(crate) fn load(&mut self, rec: AuditRecord) {
        self.records.insert(rec.seq, rec);
    }
}

impl LedgerTable for AuditLedger {
    const NAME: &'static str = "audit_ledger";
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
            let v = rec.encode().unwrap_or_default();
            h.update(seq.to_be_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
