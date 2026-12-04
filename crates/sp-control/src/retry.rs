//! PR-3 control command-ID retry table with replicated monotonically advancing exclusion floor
//! (`O4-1`, `I-ctl-4`).
//!
//! # Guarantees
//!
//! 1. **Window bounds (`O4-1`, PR-3):** Retains command identities for 24 hours
//!    ([`DEFAULT_RETRY_WINDOW_NS`]) or 100,000 entries ([`DEFAULT_RETRY_MAX_ENTRIES`]), whichever
//!    bounds first.
//! 2. **Lookup-first, then exclusion floor:** Apply looks up the existing command ID first
//!    (identical digest -> original result; changed digest -> `Conflict`), then refuses any
//!    absent identity with `admission_seq <= exclusion_floor` as `Stale` (`AppliedRejected`).
//! 3. **Leader admission sequence ordering:** Identity ordering uses the leader-assigned
//!    `admission_seq`, never wall clock or a client-restamped timestamp.
//! 4. **Bounded pruning per command:** Each command prunes at most `max_prune_per_command` entries
//!    (default [`DEFAULT_MAX_PRUNE_PER_COMMAND`] = 64), monotonically raising `exclusion_floor` to
//!    cover every pruned identity.
//! 5. **Compact metadata only (`I-ctl-4`):** Stores ONLY `(command_id, admission_seq,
//!    admitted_at_ns, content_digest, compact_outcome)` — NEVER command payload bytes.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::{Cause, Id, InvalidReason, Outcome, Refusal};

use crate::command::{CommandError, CommandResult, read_i64, read_id, read_u8, read_u64};
use crate::table::LedgerTable;

/// Default PR-3 retry window duration: 24 hours in nanoseconds.
pub const DEFAULT_RETRY_WINDOW_NS: i64 = 24 * 60 * 60 * 1_000_000_000;

/// Default PR-3 retry table entry cap: 100,000 entries.
pub const DEFAULT_RETRY_MAX_ENTRIES: usize = 100_000;

/// Default bounded number of retry entries pruned per applied command (PR-3).
pub const DEFAULT_MAX_PRUNE_PER_COMMAND: usize = 64;

/// Hard upper bound on a single encoded [`RetryRecord`] (D86, `I-ctl-4`).
pub const MAX_RETRY_RECORD_BYTES: usize = 512;

/// Configuration for the PR-3 retry table and bounded pruning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryConfig {
    pub window_ns: i64,
    pub max_entries: usize,
    pub max_prune_per_command: usize,
}

impl Default for RetryConfig {
    fn default() -> RetryConfig {
        RetryConfig {
            window_ns: DEFAULT_RETRY_WINDOW_NS,
            max_entries: DEFAULT_RETRY_MAX_ENTRIES,
            max_prune_per_command: DEFAULT_MAX_PRUNE_PER_COMMAND,
        }
    }
}

/// Compact stored outcome of an applied control command (never stores request payloads, `I-ctl-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompactOutcome {
    Applied(CommandResult),
    Rejected(Cause),
}

impl CompactOutcome {
    pub fn to_outcome(&self) -> Outcome<CommandResult> {
        match self {
            CompactOutcome::Applied(r) => Outcome::Applied(r.clone()),
            CompactOutcome::Rejected(c) => Outcome::applied_rejected(*c),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        match self {
            CompactOutcome::Applied(res) => {
                out.push(1);
                out.extend_from_slice(&res.revision.to_le_bytes());
                out.extend_from_slice(&res.cursor.index.to_le_bytes());
                out.push(res.affected.len() as u8);
                for k in &res.affected {
                    k.encode(out)?;
                }
            }
            CompactOutcome::Rejected(cause) => {
                out.push(2);
                out.push(encode_cause(*cause));
            }
        }
        Ok(())
    }

    fn decode(
        control_group: Id,
        src: &[u8],
        pos: &mut usize,
    ) -> Result<CompactOutcome, CommandError> {
        match read_u8(src, pos)? {
            1 => {
                let revision = read_u64(src, pos)?;
                let index = read_u64(src, pos)?;
                let count = read_u8(src, pos)? as usize;
                if count > crate::command::MAX_AFFECTED_KEYS {
                    return Err(CommandError::Oversized {
                        kind: "affected_keys",
                        len: count,
                        limit: crate::command::MAX_AFFECTED_KEYS,
                    });
                }
                let mut affected = Vec::with_capacity(count);
                for _ in 0..count {
                    affected.push(crate::command::RecordKey::decode(src, pos)?);
                }
                Ok(CompactOutcome::Applied(CommandResult {
                    revision,
                    affected,
                    cursor: sp_model::Cursor {
                        group: control_group,
                        index,
                    },
                }))
            }
            2 => Ok(CompactOutcome::Rejected(decode_cause(read_u8(src, pos)?)?)),
            _ => Err(CommandError::InvalidField("compact_outcome_tag")),
        }
    }
}

/// One compact entry in [`RetryTable`] (`I-ctl-4`: identity + digest + original outcome only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryRecord {
    pub command_id: Id,
    pub admission_seq: u64,
    pub admitted_at_ns: i64,
    pub content_digest: [u8; 32],
    pub outcome: CompactOutcome,
}

impl RetryRecord {
    /// Big-endian `admission_seq` key for `redb` `retry_table`: keeps inserts at the rightmost
    /// leaf and FIFO bounded pruning strictly contiguous on 1–2 leftmost leaves (eliminating
    /// random-UUID B-tree delete write amplification, `I-ctl-1`).
    pub fn key_bytes(admission_seq: u64) -> Vec<u8> {
        admission_seq.to_be_bytes().to_vec()
    }

    pub fn decode_key(key: &[u8]) -> Result<u64, CommandError> {
        if key.len() != 8 {
            return Err(CommandError::InvalidField("retry_seq_key_len"));
        }
        Ok(u64::from_be_bytes(key.try_into().expect("8 bytes")))
    }

    /// Encodes the value payload (omitting `admission_seq` and `control_group`, which are carried
    /// by the 8-byte key and control-group identity).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(self.command_id.as_bytes());
        out.extend_from_slice(&self.admitted_at_ns.to_le_bytes());
        out.extend_from_slice(&self.content_digest);
        self.outcome
            .encode(&mut out)
            .expect("compact retry outcome fits within bounds");
        debug_assert!(
            out.len() <= MAX_RETRY_RECORD_BYTES,
            "retry record exceeded MAX_RETRY_RECORD_BYTES"
        );
        out
    }

    pub fn decode_with_seq(
        admission_seq: u64,
        control_group: Id,
        src: &[u8],
    ) -> Result<RetryRecord, CommandError> {
        if src.len() > MAX_RETRY_RECORD_BYTES {
            return Err(CommandError::Oversized {
                kind: "retry_record",
                len: src.len(),
                limit: MAX_RETRY_RECORD_BYTES,
            });
        }
        let mut pos = 0usize;
        let command_id = read_id(src, &mut pos)?;
        let admitted_at_ns = read_i64(src, &mut pos)?;
        if pos + 32 > src.len() {
            return Err(CommandError::Truncated);
        }
        let mut content_digest = [0u8; 32];
        content_digest.copy_from_slice(&src[pos..pos + 32]);
        pos += 32;
        let outcome = CompactOutcome::decode(control_group, src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(RetryRecord {
            command_id,
            admission_seq,
            admitted_at_ns,
            content_digest,
            outcome,
        })
    }
}

/// Named per-record retry table implementing [`LedgerTable`] (`O4-1`, `I-ctl-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryTable {
    config: RetryConfig,
    /// Replicated, monotonically advancing exclusion floor over leader `admission_seq`.
    exclusion_floor: u64,
    /// Primary lookup by command ID.
    by_id: BTreeMap<Id, RetryRecord>,
    /// Bijective secondary ordering index by `admission_seq -> command_id` for O(1) oldest-first
    /// pruning and exact parity with `redb`'s 8-byte `admission_seq` primary key.
    by_seq: BTreeMap<u64, Id>,
    bytes_written: u64,
    touched_keys: usize,
}

impl RetryTable {
    pub fn new(config: RetryConfig) -> RetryTable {
        RetryTable {
            config,
            exclusion_floor: 0,
            by_id: BTreeMap::new(),
            by_seq: BTreeMap::new(),
            bytes_written: 0,
            touched_keys: 0,
        }
    }

    pub fn config(&self) -> RetryConfig {
        self.config
    }

    pub fn exclusion_floor(&self) -> u64 {
        self.exclusion_floor
    }

    pub fn set_exclusion_floor(&mut self, floor: u64) {
        if floor > self.exclusion_floor {
            self.exclusion_floor = floor;
        }
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn get(&self, id: &Id) -> Option<&RetryRecord> {
        self.by_id.get(id)
    }

    pub fn contains_seq(&self, admission_seq: u64) -> bool {
        self.by_seq.contains_key(&admission_seq)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Id, &RetryRecord)> {
        self.by_id.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    /// Inserts `record` into the retry table, returning its encoded `(seq_key, value)` bytes.
    pub(crate) fn insert(&mut self, record: RetryRecord) -> (Vec<u8>, Vec<u8>) {
        let seq = record.admission_seq;
        let id = record.command_id;
        let key = RetryRecord::key_bytes(seq);
        let val = record.encode();
        if let Some(prev_id) = self.by_seq.insert(seq, id)
            && prev_id != id
        {
            self.by_id.remove(&prev_id);
        }
        if let Some(prev) = self.by_id.insert(id, record)
            && prev.admission_seq != seq
        {
            self.by_seq.remove(&prev.admission_seq);
        }
        self.bytes_written = self
            .bytes_written
            .saturating_add((key.len() + val.len()) as u64);
        self.touched_keys += 1;
        (key, val)
    }

    /// Loads a record during store open or snapshot restore without counting transaction write bytes.
    /// Rejects duplicate `admission_seq` or `command_id` collisions to preserve bijection with `redb`.
    pub(crate) fn load_record(&mut self, record: RetryRecord) -> Result<(), CommandError> {
        let seq = record.admission_seq;
        let id = record.command_id;
        if self.by_seq.contains_key(&seq) || self.by_id.contains_key(&id) {
            return Err(CommandError::InvalidField("duplicate_retry_record"));
        }
        self.by_id.insert(id, record);
        self.by_seq.insert(seq, id);
        Ok(())
    }

    /// Performs bounded pruning (at most `config.max_prune_per_command` entries) of entries
    /// expired by age (`now_admitted_at_ns - entry.admitted_at_ns >= window_ns`) or exceeding
    /// `config.max_entries`, monotonically advancing `exclusion_floor` to cover every pruned
    /// identity. When count-triggered pruning fires on large tables, prunes a bounded slack batch
    /// (still `<= max_prune_per_command`) so B-tree delete cost amortizes across commits rather
    /// than touching an extra path on every single commit.
    pub(crate) fn prune_bounded(&mut self, now_admitted_at_ns: i64) -> Vec<Vec<u8>> {
        let budget = self.config.max_prune_per_command.max(1);
        let count_triggered = self.by_id.len() > self.config.max_entries;
        let count_target = if count_triggered {
            let slack = (self.config.max_entries / 16).min(budget.saturating_sub(1));
            self.config.max_entries.saturating_sub(slack)
        } else {
            self.config.max_entries
        };
        let mut removed_keys = Vec::new();
        for _ in 0..budget {
            let Some((&oldest_seq, &oldest_id)) = self.by_seq.iter().next() else {
                break;
            };
            let over_count = count_triggered && self.by_id.len() > count_target;
            let over_age = self.by_id.get(&oldest_id).is_some_and(|rec| {
                now_admitted_at_ns.saturating_sub(rec.admitted_at_ns) >= self.config.window_ns
            });
            if !over_count && !over_age {
                break;
            }
            self.by_seq.remove(&oldest_seq);
            self.by_id.remove(&oldest_id);
            if oldest_seq > self.exclusion_floor {
                self.exclusion_floor = oldest_seq;
            }
            let key = RetryRecord::key_bytes(oldest_seq);
            self.bytes_written = self.bytes_written.saturating_add(key.len() as u64);
            self.touched_keys += 1;
            removed_keys.push(key);
        }
        removed_keys
    }
}

impl LedgerTable for RetryTable {
    const NAME: &'static str = "retry_table";
    const MAX_KEY_BYTES: usize = 8;
    const MAX_VALUE_BYTES: usize = MAX_RETRY_RECORD_BYTES;

    fn record_count(&self) -> usize {
        self.by_id.len()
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
        h.update(self.exclusion_floor.to_le_bytes());
        h.update((self.by_id.len() as u64).to_le_bytes());
        for (id, rec) in &self.by_id {
            let v = rec.encode();
            h.update(id.as_bytes());
            h.update(rec.admission_seq.to_le_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

fn encode_cause(c: Cause) -> u8 {
    match c {
        Cause::NoLeader => 1,
        Cause::QuorumLostOnReadFence => 2,
        Cause::RetryableRefusal(Refusal::Overloaded) => 3,
        Cause::RetryableRefusal(Refusal::RateLimited) => 4,
        Cause::RetryableRefusal(Refusal::CatchingUp) => 5,
        Cause::ReadBehind => 6,
        Cause::Latched => 7,
        Cause::Closing => 8,
        Cause::FailedClosed => 9,
        Cause::Invalid(InvalidReason::Batch) => 10,
        Cause::Invalid(InvalidReason::Route) => 11,
        Cause::Invalid(InvalidReason::Id) => 12,
        Cause::Invalid(_) => 13,
        Cause::Unauthenticated => 14,
        Cause::Forbidden => 15,
        Cause::Conflict => 16,
        Cause::TooLarge => 17,
        Cause::Unsupported => 18,
        Cause::QuotaExceeded => 19,
        Cause::DeadlineExceeded => 20,
        Cause::Cancelled => 21,
        Cause::NotFound => 22,
        Cause::Corrupt => 23,
        Cause::Untyped => 24,
    }
}

fn decode_cause(tag: u8) -> Result<Cause, CommandError> {
    match tag {
        1 => Ok(Cause::NoLeader),
        2 => Ok(Cause::QuorumLostOnReadFence),
        3 => Ok(Cause::RetryableRefusal(Refusal::Overloaded)),
        4 => Ok(Cause::RetryableRefusal(Refusal::RateLimited)),
        5 => Ok(Cause::RetryableRefusal(Refusal::CatchingUp)),
        6 => Ok(Cause::ReadBehind),
        7 => Ok(Cause::Latched),
        8 => Ok(Cause::Closing),
        9 => Ok(Cause::FailedClosed),
        10 => Ok(Cause::Invalid(InvalidReason::Batch)),
        11 => Ok(Cause::Invalid(InvalidReason::Route)),
        12 => Ok(Cause::Invalid(InvalidReason::Id)),
        13 => Ok(Cause::Invalid(InvalidReason::Json)),
        14 => Ok(Cause::Unauthenticated),
        15 => Ok(Cause::Forbidden),
        16 => Ok(Cause::Conflict),
        17 => Ok(Cause::TooLarge),
        18 => Ok(Cause::Unsupported),
        19 => Ok(Cause::QuotaExceeded),
        20 => Ok(Cause::DeadlineExceeded),
        21 => Ok(Cause::Cancelled),
        22 => Ok(Cause::NotFound),
        23 => Ok(Cause::Corrupt),
        24 => Ok(Cause::Untyped),
        _ => Err(CommandError::InvalidField("cause_tag")),
    }
}
