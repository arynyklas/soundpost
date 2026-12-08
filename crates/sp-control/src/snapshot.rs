//! Compact, chunked control snapshot format (`SPCS` v1) bounded below the record limit
//! (`plan2` Task 2.17, `O86-1`, `I-ctl-4`).
//!
//! # Format (`docs/storage/control-v1.md`)
//!
//! * **Manifest (`SPCS` v1):** binds `cluster_id`, `control_group`, `generation`,
//!   `(applied_term, applied_index)`, `revision`, `exclusion_floor`, `last_admission_seq`,
//!   `last_admitted_at_ns`, `next_outbox_seq`, `total_chunks`, `total_records`, `state_digest`,
//!   and `manifest_digest` (SHA-256 over all chunk digests in strict `0..total_chunks` order).
//! * **Chunks (`SPCK` v1):** each chunk carries `snapshot_digest`, `chunk_index`, `total_chunks`,
//!   a packed sequence of `(table_tag, key_len, key, val_len, val)` live records, and its
//!   `chunk_digest`. Every encoded chunk is guaranteed `<= chunk_limit <= CONTROL_SNAPSHOT_RECORD_LIMIT`
//!   (64 KiB, well below the 256 KiB design §6 record limit).
//! * **Compactness (`I-ctl-4`):** only live table records and compact `RetryRecord` metadata
//!   (never historical WAL command payloads) enter the snapshot.

use core::fmt;

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::audit::AuditRecord;
use crate::command::{read_i64, read_id, read_u8, read_u16, read_u32, read_u64};
use crate::effects::OutboxRecord;
use crate::fence::BarrierSagaRecord;
use crate::policy::SourcePolicyRecord;
use crate::pump::GroupEffectHwmRecord;
use crate::reserve::{ProjectSeriesRecord, QuotaRecord, ReservationRecord};
use crate::retry::{RetryConfig, RetryRecord};
use crate::state::ControlState;
use crate::table::{
    AdmissionRecord, BookRecord, EvaluationRecord, InstanceRecord, LayoutLedger, LedgerTable,
    LoginRecord, PlanRecord, SettlementRecord, TableKind,
};

/// Magic prefix of an encoded [`ControlSnapshotManifest`] (`"SPCS"`).
pub const CONTROL_SNAPSHOT_MAGIC: [u8; 4] = *b"SPCS";

/// Magic prefix of an encoded [`ControlSnapshotChunk`] (`"SPCK"`).
pub const CONTROL_SNAPSHOT_CHUNK_MAGIC: [u8; 4] = *b"SPCK";

/// Control snapshot format version.
pub const CONTROL_SNAPSHOT_VERSION: u16 = 1;

/// Hard upper bound on a single encoded control snapshot chunk (64 KiB, strictly below the 256 KiB
/// design §6 record limit).
pub const CONTROL_SNAPSHOT_RECORD_LIMIT: usize = 64 * 1024;

/// Default target chunk size when building control snapshots (32 KiB).
pub const CONTROL_SNAPSHOT_CHUNK_TARGET: usize = 32 * 1024;

/// Fixed overhead of an encoded [`ControlSnapshotChunk`] header + trailing digest.
pub const CHUNK_ENVELOPE_OVERHEAD: usize = 4 + 2 + 32 + 4 + 4 + 4 + 32; // 82 bytes

/// Errors produced while building, encoding, decoding, or verifying a control snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    ChunkLimitExceeded {
        requested: usize,
        limit: usize,
    },
    ChunkLimitTooSmall {
        requested: usize,
        minimum: usize,
    },
    RecordExceedsChunkLimit {
        table: &'static str,
        record_bytes: usize,
        chunk_payload_cap: usize,
    },
    BadMagic,
    UnsupportedVersion(u16),
    Truncated,
    TrailingBytes,
    ChunkCountMismatch {
        expected: u32,
        got: usize,
    },
    ChunkIndexOutOfOrder {
        expected: u32,
        got: u32,
    },
    SnapshotDigestMismatch {
        chunk_index: u32,
    },
    ChunkDigestMismatch {
        chunk_index: u32,
    },
    ManifestDigestMismatch,
    StateDigestMismatch,
    CorruptRecord(String),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChunkLimitExceeded { requested, limit } => {
                write!(f, "chunk limit {requested} exceeds record limit {limit}")
            }
            Self::ChunkLimitTooSmall { requested, minimum } => {
                write!(f, "chunk limit {requested} below minimum {minimum}")
            }
            Self::RecordExceedsChunkLimit {
                table,
                record_bytes,
                chunk_payload_cap,
            } => write!(
                f,
                "record in `{table}` ({record_bytes} B) exceeds chunk payload cap ({chunk_payload_cap} B)"
            ),
            Self::BadMagic => write!(f, "bad control snapshot magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported control snapshot version {v}"),
            Self::Truncated => write!(f, "truncated control snapshot"),
            Self::TrailingBytes => write!(f, "trailing bytes in control snapshot"),
            Self::ChunkCountMismatch { expected, got } => {
                write!(
                    f,
                    "snapshot chunk count mismatch: expected {expected}, got {got}"
                )
            }
            Self::ChunkIndexOutOfOrder { expected, got } => {
                write!(
                    f,
                    "snapshot chunk index mismatch: expected {expected}, got {got}"
                )
            }
            Self::SnapshotDigestMismatch { chunk_index } => {
                write!(
                    f,
                    "chunk {chunk_index} bound to a different snapshot digest"
                )
            }
            Self::ChunkDigestMismatch { chunk_index } => {
                write!(f, "chunk {chunk_index} SHA-256 digest mismatch")
            }
            Self::ManifestDigestMismatch => write!(f, "control snapshot manifest digest mismatch"),
            Self::StateDigestMismatch => write!(f, "restored control state digest mismatch"),
            Self::CorruptRecord(why) => write!(f, "corrupt control snapshot record: {why}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Canonical manifest of a compact chunked control snapshot (`O86-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlSnapshotManifest {
    pub cluster_id: Id,
    pub control_group: Id,
    pub generation: u64,
    pub applied_term: u64,
    pub applied_index: u64,
    pub revision: u64,
    pub exclusion_floor: u64,
    pub last_admission_seq: u64,
    pub last_admitted_at_ns: i64,
    pub next_outbox_seq: u64,
    pub total_chunks: u32,
    pub total_records: u64,
    pub state_digest: [u8; 32],
    pub manifest_digest: [u8; 32],
}

impl ControlSnapshotManifest {
    /// Digest identifying the snapshot metadata before chunk assembly (stamped into every chunk).
    pub fn identity_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(CONTROL_SNAPSHOT_MAGIC);
        h.update(CONTROL_SNAPSHOT_VERSION.to_le_bytes());
        h.update(self.cluster_id.as_bytes());
        h.update(self.control_group.as_bytes());
        h.update(self.generation.to_le_bytes());
        h.update(self.applied_term.to_le_bytes());
        h.update(self.applied_index.to_le_bytes());
        h.update(self.revision.to_le_bytes());
        h.update(self.exclusion_floor.to_le_bytes());
        h.update(self.last_admission_seq.to_le_bytes());
        h.update(self.last_admitted_at_ns.to_le_bytes());
        h.update(self.next_outbox_seq.to_le_bytes());
        h.update(self.state_digest);
        h.finalize().into()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(180);
        out.extend_from_slice(&CONTROL_SNAPSHOT_MAGIC);
        out.extend_from_slice(&CONTROL_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(self.cluster_id.as_bytes());
        out.extend_from_slice(self.control_group.as_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.applied_term.to_le_bytes());
        out.extend_from_slice(&self.applied_index.to_le_bytes());
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&self.exclusion_floor.to_le_bytes());
        out.extend_from_slice(&self.last_admission_seq.to_le_bytes());
        out.extend_from_slice(&self.last_admitted_at_ns.to_le_bytes());
        out.extend_from_slice(&self.next_outbox_seq.to_le_bytes());
        out.extend_from_slice(&self.total_chunks.to_le_bytes());
        out.extend_from_slice(&self.total_records.to_le_bytes());
        out.extend_from_slice(&self.state_digest);
        out.extend_from_slice(&self.manifest_digest);
        out
    }

    pub fn decode(src: &[u8]) -> Result<ControlSnapshotManifest, SnapshotError> {
        if src.len() < 4 || src[0..4] != CONTROL_SNAPSHOT_MAGIC {
            return Err(SnapshotError::BadMagic);
        }
        let mut pos = 4usize;
        let ver = read_u16(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        if ver != CONTROL_SNAPSHOT_VERSION {
            return Err(SnapshotError::UnsupportedVersion(ver));
        }
        let map_id_err = |e: crate::command::CommandError| match e {
            crate::command::CommandError::Truncated => SnapshotError::Truncated,
            other => SnapshotError::CorruptRecord(other.to_string()),
        };
        let cluster_id = read_id(src, &mut pos).map_err(map_id_err)?;
        let control_group = read_id(src, &mut pos).map_err(map_id_err)?;
        let generation = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let applied_term = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let applied_index = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let revision = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let exclusion_floor = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let last_admission_seq = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let last_admitted_at_ns = read_i64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let next_outbox_seq = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let total_chunks = read_u32(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let total_records = read_u64(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        if pos + 64 > src.len() {
            return Err(SnapshotError::Truncated);
        }
        let mut state_digest = [0u8; 32];
        state_digest.copy_from_slice(&src[pos..pos + 32]);
        pos += 32;
        let mut manifest_digest = [0u8; 32];
        manifest_digest.copy_from_slice(&src[pos..pos + 32]);
        pos += 32;
        if pos != src.len() {
            return Err(SnapshotError::TrailingBytes);
        }
        Ok(ControlSnapshotManifest {
            cluster_id,
            control_group,
            generation,
            applied_term,
            applied_index,
            revision,
            exclusion_floor,
            last_admission_seq,
            last_admitted_at_ns,
            next_outbox_seq,
            total_chunks,
            total_records,
            state_digest,
            manifest_digest,
        })
    }
}

/// One integrity-checked chunk of a control snapshot (`encoded_len() <= chunk_limit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlSnapshotChunk {
    pub snapshot_digest: [u8; 32],
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub payload: Vec<u8>,
    pub chunk_digest: [u8; 32],
}

impl ControlSnapshotChunk {
    pub fn compute_digest(
        snapshot_digest: &[u8; 32],
        chunk_index: u32,
        total_chunks: u32,
        payload: &[u8],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(CONTROL_SNAPSHOT_CHUNK_MAGIC);
        h.update(CONTROL_SNAPSHOT_VERSION.to_le_bytes());
        h.update(snapshot_digest);
        h.update(chunk_index.to_le_bytes());
        h.update(total_chunks.to_le_bytes());
        h.update((payload.len() as u32).to_le_bytes());
        h.update(payload);
        h.finalize().into()
    }

    pub fn encoded_len(&self) -> usize {
        CHUNK_ENVELOPE_OVERHEAD + self.payload.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&CONTROL_SNAPSHOT_CHUNK_MAGIC);
        out.extend_from_slice(&CONTROL_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.snapshot_digest);
        out.extend_from_slice(&self.chunk_index.to_le_bytes());
        out.extend_from_slice(&self.total_chunks.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.chunk_digest);
        out
    }

    pub fn decode(src: &[u8]) -> Result<ControlSnapshotChunk, SnapshotError> {
        if src.len() > CONTROL_SNAPSHOT_RECORD_LIMIT {
            return Err(SnapshotError::ChunkLimitExceeded {
                requested: src.len(),
                limit: CONTROL_SNAPSHOT_RECORD_LIMIT,
            });
        }
        if src.len() < 4 || src[0..4] != CONTROL_SNAPSHOT_CHUNK_MAGIC {
            return Err(SnapshotError::BadMagic);
        }
        if src.len() < CHUNK_ENVELOPE_OVERHEAD {
            return Err(SnapshotError::Truncated);
        }
        let mut pos = 4usize;
        let ver = read_u16(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        if ver != CONTROL_SNAPSHOT_VERSION {
            return Err(SnapshotError::UnsupportedVersion(ver));
        }
        let mut snapshot_digest = [0u8; 32];
        snapshot_digest.copy_from_slice(&src[pos..pos + 32]);
        pos += 32;
        let chunk_index = read_u32(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let total_chunks = read_u32(src, &mut pos).map_err(|_| SnapshotError::Truncated)?;
        let payload_len = read_u32(src, &mut pos).map_err(|_| SnapshotError::Truncated)? as usize;
        let expected_end = pos
            .checked_add(payload_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(SnapshotError::Truncated)?;
        if expected_end > src.len() {
            return Err(SnapshotError::Truncated);
        }
        if expected_end < src.len() {
            return Err(SnapshotError::TrailingBytes);
        }
        let payload = src[pos..pos + payload_len].to_vec();
        pos += payload_len;
        let mut chunk_digest = [0u8; 32];
        chunk_digest.copy_from_slice(&src[pos..pos + 32]);
        Ok(ControlSnapshotChunk {
            snapshot_digest,
            chunk_index,
            total_chunks,
            payload,
            chunk_digest,
        })
    }
}

/// Complete compact chunked control snapshot (`O86-1`, `I-ctl-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub manifest: ControlSnapshotManifest,
    pub chunks: Vec<ControlSnapshotChunk>,
}

/// Builds a compact, chunked [`ControlSnapshot`] from `state` with every encoded chunk strictly
/// `<= chunk_limit <= CONTROL_SNAPSHOT_RECORD_LIMIT` (`O86-1`, `I-ctl-4`).
pub fn build_control_snapshot(
    cluster_id: Id,
    generation: u64,
    state: &ControlState,
    chunk_limit: usize,
) -> Result<ControlSnapshot, SnapshotError> {
    if chunk_limit > CONTROL_SNAPSHOT_RECORD_LIMIT {
        return Err(SnapshotError::ChunkLimitExceeded {
            requested: chunk_limit,
            limit: CONTROL_SNAPSHOT_RECORD_LIMIT,
        });
    }
    let min_limit = CHUNK_ENVELOPE_OVERHEAD + 2048;
    if chunk_limit < min_limit {
        return Err(SnapshotError::ChunkLimitTooSmall {
            requested: chunk_limit,
            minimum: min_limit,
        });
    }
    let payload_cap = chunk_limit - CHUNK_ENVELOPE_OVERHEAD;

    // Collect live records in canonical table order (never historical WAL command payloads).
    let mut packed_chunks: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut total_records = 0u64;

    let mut push_record = |table: TableKind, k: &[u8], v: &[u8]| -> Result<(), SnapshotError> {
        let entry_bytes = 1 + 2 + k.len() + 4 + v.len();
        if entry_bytes > payload_cap {
            return Err(SnapshotError::RecordExceedsChunkLimit {
                table: table.name(),
                record_bytes: entry_bytes,
                chunk_payload_cap: payload_cap,
            });
        }
        if !cur.is_empty() && cur.len() + entry_bytes > payload_cap {
            packed_chunks.push(core::mem::take(&mut cur));
        }
        cur.push(table as u8);
        cur.extend_from_slice(&(k.len() as u16).to_le_bytes());
        cur.extend_from_slice(k);
        cur.extend_from_slice(&(v.len() as u32).to_le_bytes());
        cur.extend_from_slice(v);
        total_records += 1;
        Ok(())
    };

    for (rid, rec) in state.admissions().iter() {
        push_record(TableKind::Admission, rid.as_bytes(), &rec.encode())?;
    }
    for (&(wid, scope), rec) in state.settlements().iter() {
        let k = SettlementRecord::key_bytes(wid, scope);
        push_record(TableKind::Settlement, &k, &rec.encode())?;
    }
    for (_, rec) in state.retry().iter() {
        let k = RetryRecord::key_bytes(rec.admission_seq);
        push_record(TableKind::Retry, &k, &rec.encode())?;
    }
    for (&(org, bid), rec) in state.books().iter() {
        let k = BookRecord::key_bytes(org, bid);
        push_record(TableKind::Book, &k, &rec.encode())?;
    }
    for (key, rec) in state.instances().iter() {
        push_record(TableKind::Instance, key.as_bytes(), &rec.encode())?;
    }
    for (&(p, s), rec) in state.logins().iter() {
        let k = LoginRecord::key_bytes(p, s);
        push_record(TableKind::Login, &k, &rec.encode())?;
    }
    for (k, v) in state.layout().encode_all_records() {
        push_record(TableKind::Layout, &k, &v)?;
    }
    for (k, v) in state.authority().encode_all_records() {
        push_record(TableKind::Authority, &k, &v)?;
    }
    for (seq, rec) in state.outbox().iter() {
        push_record(TableKind::Outbox, &seq.to_be_bytes(), &rec.encode())?;
    }
    for (rid, rec) in state.reservations().iter() {
        let v = rec
            .encode()
            .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
        push_record(TableKind::Reservation, rid.as_bytes(), &v)?;
    }
    for (target, rec) in state.quotas().iter() {
        push_record(TableKind::Quota, &target.key_bytes(), &rec.encode())?;
    }
    for (&(org, project, sid), rec) in state.series().iter() {
        let k = ProjectSeriesRecord::key_bytes(org, project, sid);
        push_record(TableKind::Series, &k, &rec.encode())?;
    }
    for (op_id, rec) in state.sagas().iter() {
        let v = rec
            .encode()
            .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
        push_record(TableKind::Saga, op_id.as_bytes(), &v)?;
    }
    for (&(org, project, source), rec) in state.policies().iter() {
        let k = SourcePolicyRecord::key_bytes(org, project, source);
        push_record(TableKind::Policy, &k, &rec.encode())?;
    }
    for (seq, rec) in state.audits().iter() {
        let v = rec
            .encode()
            .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
        push_record(TableKind::Audit, &AuditRecord::key_bytes(*seq), &v)?;
    }
    for (group, rec) in state.effect_hwms().iter() {
        push_record(TableKind::EffectHwm, group.as_bytes(), &rec.encode())?;
    }
    for (&(org, pid), rec) in state.plans().iter() {
        let k = PlanRecord::key_bytes(org, pid);
        push_record(TableKind::Plan, &k, &rec.encode())?;
    }
    for (&(org, rid, ts), rec) in state.evaluations().iter() {
        let k = EvaluationRecord::key_bytes(org, rid, ts);
        push_record(TableKind::Evaluation, &k, &rec.encode())?;
    }
    for (k, v) in state.erasure().iter_rows() {
        push_record(TableKind::Erasure, &k, &v)?;
    }
    for (k, v) in state.registry().iter_rows() {
        push_record(TableKind::Registry, &k, &v)?;
    }
    for (k, v) in state.rules().iter_rows() {
        push_record(TableKind::Rules, &k, &v)?;
    }
    for (k, v) in state.workflow().iter_rows() {
        push_record(TableKind::Workflow, &k, &v)?;
    }

    if !cur.is_empty() || packed_chunks.is_empty() {
        packed_chunks.push(cur);
    }

    let total_chunks = packed_chunks.len() as u32;
    let state_digest = state.state_digest();
    let mut manifest = ControlSnapshotManifest {
        cluster_id,
        control_group: state.control_group(),
        generation,
        applied_term: state.applied_term(),
        applied_index: state.applied_index(),
        revision: state.revision(),
        exclusion_floor: state.retry().exclusion_floor(),
        last_admission_seq: state.last_admission_seq(),
        last_admitted_at_ns: state.last_admitted_at_ns(),
        next_outbox_seq: state.next_outbox_seq,
        total_chunks,
        total_records,
        state_digest,
        manifest_digest: [0u8; 32],
    };
    let snapshot_digest = manifest.identity_digest();

    let mut chunks = Vec::with_capacity(packed_chunks.len());
    let mut manifest_hasher = Sha256::new();
    manifest_hasher.update(snapshot_digest);
    manifest_hasher.update(total_chunks.to_le_bytes());
    manifest_hasher.update(total_records.to_le_bytes());
    for (idx, payload) in packed_chunks.into_iter().enumerate() {
        let chunk_index = idx as u32;
        let chunk_digest = ControlSnapshotChunk::compute_digest(
            &snapshot_digest,
            chunk_index,
            total_chunks,
            &payload,
        );
        manifest_hasher.update(chunk_digest);
        chunks.push(ControlSnapshotChunk {
            snapshot_digest,
            chunk_index,
            total_chunks,
            payload,
            chunk_digest,
        });
    }
    manifest.manifest_digest = manifest_hasher.finalize().into();

    Ok(ControlSnapshot { manifest, chunks })
}

/// Verifies every chunk digest, manifest digest, and reconstructed state digest, returning a fresh
/// [`ControlState`] (`O86-1`).
pub fn verify_and_restore_snapshot(
    snapshot: &ControlSnapshot,
    retry_config: RetryConfig,
) -> Result<ControlState, SnapshotError> {
    let m = &snapshot.manifest;
    if snapshot.chunks.len() != m.total_chunks as usize {
        return Err(SnapshotError::ChunkCountMismatch {
            expected: m.total_chunks,
            got: snapshot.chunks.len(),
        });
    }
    let expected_snap_digest = m.identity_digest();

    let mut manifest_hasher = Sha256::new();
    manifest_hasher.update(expected_snap_digest);
    manifest_hasher.update(m.total_chunks.to_le_bytes());
    manifest_hasher.update(m.total_records.to_le_bytes());

    let mut state = ControlState::new(m.control_group, retry_config);
    state.revision = m.revision;
    state.applied_term = m.applied_term;
    state.applied_index = m.applied_index;
    state.last_admission_seq = m.last_admission_seq;
    state.last_admitted_at_ns = m.last_admitted_at_ns;
    state.next_outbox_seq = m.next_outbox_seq;
    state.retry.set_exclusion_floor(m.exclusion_floor);

    let mut layout_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen_records = 0u64;

    for (expected_idx, chunk) in snapshot.chunks.iter().enumerate() {
        let expected_idx = expected_idx as u32;
        if chunk.chunk_index != expected_idx || chunk.total_chunks != m.total_chunks {
            return Err(SnapshotError::ChunkIndexOutOfOrder {
                expected: expected_idx,
                got: chunk.chunk_index,
            });
        }
        if chunk.encoded_len() > CONTROL_SNAPSHOT_RECORD_LIMIT {
            return Err(SnapshotError::ChunkLimitExceeded {
                requested: chunk.encoded_len(),
                limit: CONTROL_SNAPSHOT_RECORD_LIMIT,
            });
        }
        if chunk.snapshot_digest != expected_snap_digest {
            return Err(SnapshotError::SnapshotDigestMismatch {
                chunk_index: chunk.chunk_index,
            });
        }
        let actual_digest = ControlSnapshotChunk::compute_digest(
            &chunk.snapshot_digest,
            chunk.chunk_index,
            chunk.total_chunks,
            &chunk.payload,
        );
        if actual_digest != chunk.chunk_digest {
            return Err(SnapshotError::ChunkDigestMismatch {
                chunk_index: chunk.chunk_index,
            });
        }
        manifest_hasher.update(chunk.chunk_digest);

        let mut pos = 0usize;
        let buf = &chunk.payload;
        while pos < buf.len() {
            let tag = read_u8(buf, &mut pos).map_err(|_| SnapshotError::Truncated)?;
            let table = TableKind::from_u8(tag)
                .ok_or_else(|| SnapshotError::CorruptRecord(format!("unknown table tag {tag}")))?;
            let klen = read_u16(buf, &mut pos).map_err(|_| SnapshotError::Truncated)? as usize;
            let key_end = pos.checked_add(klen).ok_or(SnapshotError::Truncated)?;
            if key_end > buf.len() {
                return Err(SnapshotError::Truncated);
            }
            let key = &buf[pos..key_end];
            pos = key_end;
            let vlen = read_u32(buf, &mut pos).map_err(|_| SnapshotError::Truncated)? as usize;
            let val_end = pos.checked_add(vlen).ok_or(SnapshotError::Truncated)?;
            if val_end > buf.len() {
                return Err(SnapshotError::Truncated);
            }
            let val = &buf[pos..val_end];
            pos = val_end;

            match table {
                TableKind::Admission => {
                    let rec = AdmissionRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.reservation_id.as_bytes() {
                        return Err(SnapshotError::CorruptRecord(
                            "admission key mismatch".to_owned(),
                        ));
                    }
                    state.admissions.load(rec);
                }
                TableKind::Settlement => {
                    let rec = SettlementRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != SettlementRecord::key_bytes(rec.window_id, rec.scope).as_slice() {
                        return Err(SnapshotError::CorruptRecord(
                            "settlement key mismatch".to_owned(),
                        ));
                    }
                    state.settlements.load(rec);
                }
                TableKind::Retry => {
                    let seq = RetryRecord::decode_key(key)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    let rec = RetryRecord::decode_with_seq(seq, m.control_group, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    state
                        .retry
                        .load_record(rec)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                }
                TableKind::Book => {
                    let (org, bid) = BookRecord::decode_key(key)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    let rec = BookRecord::decode_with_key(org, bid, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    state.books.load(rec);
                }
                TableKind::Instance => {
                    let rec = InstanceRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.key.as_bytes() {
                        return Err(SnapshotError::CorruptRecord(
                            "instance key mismatch".to_owned(),
                        ));
                    }
                    state.instances.load(rec);
                }
                TableKind::Login => {
                    let rec = LoginRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != LoginRecord::key_bytes(rec.principal, rec.session_id).as_slice() {
                        return Err(SnapshotError::CorruptRecord(
                            "login key mismatch".to_owned(),
                        ));
                    }
                    state.logins.load(rec);
                }
                TableKind::Layout => {
                    layout_rows.push((key.to_vec(), val.to_vec()));
                }
                TableKind::Authority => {
                    state
                        .authority
                        .load_row(key, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                }
                TableKind::Outbox => {
                    let rec = OutboxRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.seq.to_be_bytes() {
                        return Err(SnapshotError::CorruptRecord(
                            "outbox key mismatch".to_owned(),
                        ));
                    }
                    state.outbox.load(rec);
                }
                TableKind::Reservation => {
                    let rec = ReservationRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.reservation_id.as_bytes() {
                        return Err(SnapshotError::CorruptRecord(
                            "reservation key mismatch".to_owned(),
                        ));
                    }
                    state.reservations.load(rec);
                }
                TableKind::Quota => {
                    let rec = QuotaRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.target.key_bytes().as_slice() {
                        return Err(SnapshotError::CorruptRecord(
                            "quota key mismatch".to_owned(),
                        ));
                    }
                    state.quotas.load(rec);
                }
                TableKind::Series => {
                    let rec = ProjectSeriesRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key
                        != ProjectSeriesRecord::key_bytes(rec.org, rec.project, rec.series_id)
                            .as_slice()
                    {
                        return Err(SnapshotError::CorruptRecord(
                            "series key mismatch".to_owned(),
                        ));
                    }
                    state.series.load(rec);
                }
                TableKind::Saga => {
                    let rec = BarrierSagaRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.operation_id.as_bytes() {
                        return Err(SnapshotError::CorruptRecord("saga key mismatch".to_owned()));
                    }
                    state.sagas.load(rec);
                }
                TableKind::Policy => {
                    let rec = SourcePolicyRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key
                        != SourcePolicyRecord::key_bytes(rec.org, rec.project, rec.source)
                            .as_slice()
                    {
                        return Err(SnapshotError::CorruptRecord(
                            "policy key mismatch".to_owned(),
                        ));
                    }
                    state.policies.load(rec);
                }
                TableKind::Audit => {
                    let rec = AuditRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != AuditRecord::key_bytes(rec.seq).as_slice() {
                        return Err(SnapshotError::CorruptRecord(
                            "audit key mismatch".to_owned(),
                        ));
                    }
                    state.audits.load(rec);
                }
                TableKind::EffectHwm => {
                    let rec = GroupEffectHwmRecord::decode(val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    if key != rec.group.as_bytes() {
                        return Err(SnapshotError::CorruptRecord(
                            "effect_hwm key mismatch".to_owned(),
                        ));
                    }
                    state.effect_hwms.load(rec);
                }
                TableKind::Plan => {
                    let (org, pid) = PlanRecord::decode_key(key)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    let rec = PlanRecord::decode_with_key(org, pid, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    state.plans.load(rec);
                }
                TableKind::Evaluation => {
                    let (org, rid, ts) = EvaluationRecord::decode_key(key)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    let rec = EvaluationRecord::decode_with_key(org, rid, ts, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                    state.evaluations.load(rec);
                }
                TableKind::Erasure => {
                    state
                        .erasure
                        .load_row(key, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                }
                TableKind::Registry => {
                    state
                        .registry
                        .load_row(key, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                }
                TableKind::Rules => {
                    state
                        .rules
                        .load_row(key, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                }
                TableKind::Workflow => {
                    state
                        .workflow
                        .load_row(key, val)
                        .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
                }
            }
            seen_records += 1;
        }
    }

    let computed_manifest: [u8; 32] = manifest_hasher.finalize().into();
    if computed_manifest != m.manifest_digest {
        return Err(SnapshotError::ManifestDigestMismatch);
    }
    if seen_records != m.total_records {
        return Err(SnapshotError::CorruptRecord(format!(
            "record count mismatch: manifest {}, decoded {seen_records}",
            m.total_records
        )));
    }
    if !layout_rows.is_empty() {
        state.layout = LayoutLedger::restore_from_records(&layout_rows)
            .map_err(|e| SnapshotError::CorruptRecord(e.to_string()))?;
    }
    state.reconcile_audit_hwms();

    let digest_matches = state.state_digest() == m.state_digest
        || (state.rules().record_count() == 0
            && state.workflow().record_count() == 0
            && state.legacy_pre_phase4_state_digest() == m.state_digest);
    if !digest_matches {
        return Err(SnapshotError::StateDigestMismatch);
    }
    Ok(state)
}
