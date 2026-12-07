//! Control write domain, dedicated WAL, `redb` per-record 2PC state store, PR-4 cut cadence,
//! atomic snapshot installation, dedicated owner loop, and reserved-capacity I/O pools
//! (`plan2` Task 2.17).
//!
//! Covers obligations `O32-1`, `O86-1`, `I-ctl-1`, `I-ctl-2`, `I-ctl-4`, and `D7.1-22`.
//!
//! This module is scanned by `cargo xtask lint-seams` (zero `std::fs`, `std::time`, `std::net`,
//! `std::thread`, `std::process`, or ambient randomness). Dedicated thread pools reuse
//! [`sp_storage::pool::Pool`] and [`sp_storage::pool::OrderedPool`].

use core::fmt;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use redb::{
    BackendError, Builder, Database, Durability, ReadTransaction, ReadableDatabase, ReadableTable,
    StorageBackend, TableDefinition, WriteTransaction,
};
use sp_durablefs::{
    Domain, DomainDisk, DurableDisk, GenerationRoot, LatchPolicy, MAX_MANIFEST_SEGMENTS, Member,
    MemberGate, MutableFile, Publication, child_dir,
};
use sp_model::{Cause, Fault, Id, Outcome, Signal, Stage};
use sp_sim::{Disk, DiskError, DiskResult};
use sp_storage::pool::{Job, OrderedPool, Pool, Refused};
use sp_storage::pressure::{AdmissionDecision, PressureRefusal, PressureStatus, PressureTracker};
use sp_storage::wal::{GroupConfig, GroupWal, HardState, Input};

use crate::apply::apply_entry;
use crate::audit::{AuditAction, AuditRecord};
use crate::authority::AuthorityPublisher;
use crate::command::{
    Body, Command, CommandError, CommandResult, CommandScope, ControlEntry, Precondition, read_i64,
    read_id, read_u16, read_u64,
};
use crate::effects::{ControlEffect, OutboxRecord};
use crate::fence::BarrierSagaRecord;
use crate::layout::{CONTROL_GROUP_ID, Incarnation, LayoutTable, NodeId};
use crate::policy::SourcePolicyRecord;
use crate::pump::GroupEffectHwmRecord;
use crate::reserve::{ProjectSeriesRecord, QuotaRecord, ReservationRecord};
use crate::retry::{RetryConfig, RetryRecord};
use crate::snapshot::{
    ControlSnapshot, SnapshotError, build_control_snapshot, verify_and_restore_snapshot,
};
use crate::state::ControlState;
use crate::table::{
    AdmissionRecord, BookRecord, EvaluationRecord, InstanceRecord, LayoutLedger, LoginRecord,
    PlanRecord, SettlementRecord, TableKind, WriteDelta,
};

/// Default PR-4 control cut cadence: command count threshold (`docs/storage/control-v1.md`).
pub const DEFAULT_CUT_COMMANDS: u64 = 2_048;

/// Default PR-4 control cut cadence: WAL tail byte threshold (4 MiB, `docs/storage/control-v1.md`).
pub const DEFAULT_CUT_BYTES: u64 = 4 * 1024 * 1024;

/// Format version for the control domain and its identity record.
pub const CONTROL_FORMAT_VERSION: u16 = 1;

/// Layout version for the control domain.
pub const CONTROL_LAYOUT_VERSION: u16 = 1;

const CONTROL_IDENTITY_FILE: &str = "CONTROL_ID";
const CONTROL_IDENTITY_MAGIC: [u8; 4] = *b"SPCI";
const CUT_META_FILE: &str = "CUT_META";
const CUT_META_MAGIC: [u8; 4] = *b"SPCM";
const DB_FILE: &str = "control.redb";
const TEMP_DB_FILE: &str = "control.redb.new";
const DB_CACHE_BYTES: usize = 16 << 20;

// Named per-record redb tables (D84, D85, D108).
const TBL_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("control_meta");
const TBL_ADMISSION: TableDefinition<&[u8], &[u8]> = TableDefinition::new("admission_ledger");
const TBL_SETTLEMENT: TableDefinition<&[u8], &[u8]> = TableDefinition::new("settlement_ledger");
const TBL_RETRY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("retry_table");
const TBL_BOOK: TableDefinition<&[u8], &[u8]> = TableDefinition::new("book_ledger");
const TBL_INSTANCE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("instance_ledger");
const TBL_LOGIN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("login_ledger");
const TBL_LAYOUT: TableDefinition<&[u8], &[u8]> = TableDefinition::new("layout_ledger");
const TBL_AUTHORITY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("authority_ledger");
const TBL_OUTBOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("outbox_ledger");
const TBL_RESERVATION: TableDefinition<&[u8], &[u8]> = TableDefinition::new("reservation_ledger");
const TBL_QUOTA: TableDefinition<&[u8], &[u8]> = TableDefinition::new("quota_ledger");
const TBL_SERIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("series_ledger");
const TBL_SAGA: TableDefinition<&[u8], &[u8]> = TableDefinition::new("saga_ledger");
const TBL_POLICY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("policy_ledger");
const TBL_AUDIT: TableDefinition<&[u8], &[u8]> = TableDefinition::new("audit_ledger");
const TBL_EFFECT_HWM: TableDefinition<&[u8], &[u8]> = TableDefinition::new("effect_hwm_ledger");
const TBL_PLAN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("plan_ledger");
const TBL_EVALUATION: TableDefinition<&[u8], &[u8]> = TableDefinition::new("evaluation_ledger");
const TBL_ERASURE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("erasure_ledger");
const TBL_REGISTRY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("registry_ledger");
const TBL_RULES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("rules_ledger");
const TBL_WORKFLOW: TableDefinition<&[u8], &[u8]> = TableDefinition::new("workflow_ledger");
const META_HEADER_KEY: &[u8] = b"header";

// ------------------------------------------------------------------------------------------------
// Identity, Cut Policy, Pools, Owner Loop
// ------------------------------------------------------------------------------------------------

/// Durable identity record stored in `<control-domain>/CONTROL_ID` (`O86-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlIdentity {
    pub cluster_id: Id,
    pub node_id: NodeId,
    pub incarnation: Incarnation,
    pub control_group: Id,
    pub format_version: u16,
    pub layout_version: u16,
}

impl ControlIdentity {
    pub fn new(
        cluster_id: Id,
        node_id: NodeId,
        incarnation: Incarnation,
        control_group: Id,
    ) -> ControlIdentity {
        ControlIdentity {
            cluster_id,
            node_id,
            incarnation,
            control_group,
            format_version: CONTROL_FORMAT_VERSION,
            layout_version: CONTROL_LAYOUT_VERSION,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(&CONTROL_IDENTITY_MAGIC);
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.extend_from_slice(&self.layout_version.to_le_bytes());
        out.extend_from_slice(self.cluster_id.as_bytes());
        out.extend_from_slice(&self.node_id.to_le_bytes());
        out.extend_from_slice(&self.incarnation.to_le_bytes());
        out.extend_from_slice(self.control_group.as_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ControlIdentity, CommandError> {
        if src.len() < 4 || src[0..4] != CONTROL_IDENTITY_MAGIC {
            return Err(CommandError::BadMagic);
        }
        let mut pos = 4usize;
        let format_version = read_u16(src, &mut pos)?;
        let layout_version = read_u16(src, &mut pos)?;
        let cluster_id = read_id(src, &mut pos)?;
        let node_id = read_u64(src, &mut pos)?;
        let incarnation = read_u64(src, &mut pos)?;
        let control_group = read_id(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ControlIdentity {
            cluster_id,
            node_id,
            incarnation,
            control_group,
            format_version,
            layout_version,
        })
    }
}

/// PR-4 control cut cadence thresholds (`O32-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlCutPolicy {
    pub max_tail_commands: u64,
    pub max_tail_bytes: u64,
}

impl Default for ControlCutPolicy {
    fn default() -> ControlCutPolicy {
        ControlCutPolicy {
            max_tail_commands: DEFAULT_CUT_COMMANDS,
            max_tail_bytes: DEFAULT_CUT_BYTES,
        }
    }
}

impl ControlCutPolicy {
    pub fn should_cut(self, tail_commands: u64, tail_bytes: u64) -> bool {
        (self.max_tail_commands > 0 && tail_commands >= self.max_tail_commands)
            || (self.max_tail_bytes > 0 && tail_bytes >= self.max_tail_bytes)
    }
}

/// Reserved capacity configuration for control's dedicated I/O pools (`D7.1-22`, `I-ctl-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPoolConfig {
    pub wal_threads: usize,
    pub wal_max_jobs: usize,
    pub wal_max_bytes: u64,
    pub apply_threads: usize,
    pub apply_max_jobs: usize,
    pub apply_max_bytes: u64,
    pub read_threads: usize,
    pub read_max_jobs: usize,
    pub read_max_bytes: u64,
}

impl Default for ControlPoolConfig {
    fn default() -> ControlPoolConfig {
        ControlPoolConfig {
            wal_threads: 1,
            wal_max_jobs: 128,
            wal_max_bytes: 16 * 1024 * 1024,
            apply_threads: 1,
            apply_max_jobs: 128,
            apply_max_bytes: 16 * 1024 * 1024,
            read_threads: 2,
            read_max_jobs: 256,
            read_max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Dedicated control-plane WAL, ordered apply lane, and read worker pools, completely independent
/// of any data group's pools (`D7.1-22`, `I-ctl-2`).
pub struct ControlPools {
    config: ControlPoolConfig,
    wal: Pool,
    apply: OrderedPool,
    read: Pool,
}

impl ControlPools {
    pub fn new(config: ControlPoolConfig) -> ControlPools {
        ControlPools {
            config,
            wal: Pool::new(
                "sp-ctl-wal",
                config.wal_threads,
                config.wal_max_jobs,
                config.wal_max_bytes,
            ),
            apply: OrderedPool::new(
                "sp-ctl-apply",
                config.apply_threads,
                config.apply_max_jobs,
                config.apply_max_bytes,
            ),
            read: Pool::new(
                "sp-ctl-read",
                config.read_threads,
                config.read_max_jobs,
                config.read_max_bytes,
            ),
        }
    }

    pub fn reserved_capacity(&self) -> ControlPoolConfig {
        self.config
    }

    pub fn submit_wal(&self, bytes: u64, job: Job) -> Result<(), Refused> {
        self.wal.submit(bytes, job)
    }

    pub fn submit_apply(&self, bytes: u64, job: Job) -> Result<(), Refused> {
        self.apply.submit(CONTROL_GROUP_ID as u16, bytes, job)
    }

    pub fn submit_read(&self, bytes: u64, job: Job) -> Result<(), Refused> {
        self.read.submit(bytes, job)
    }

    pub fn close(&self) {
        self.wal.close();
        self.apply.close();
        self.read.close();
    }
}

/// Sans-IO control owner loop batching submitted commands for single-WAL group commit (`D7.1-22`).
#[derive(Clone, Debug)]
pub struct ControlOwnerLoop {
    control_group: Id,
    pending: VecDeque<Command>,
    dispatched_batches: u64,
}

impl ControlOwnerLoop {
    pub fn new(control_group: Id) -> ControlOwnerLoop {
        ControlOwnerLoop {
            control_group,
            pending: VecDeque::new(),
            dispatched_batches: 0,
        }
    }

    pub fn control_group(&self) -> Id {
        self.control_group
    }

    pub fn submit_command(&mut self, command: Command) {
        self.pending.push_back(command);
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn dispatched_batches(&self) -> u64 {
        self.dispatched_batches
    }

    /// Drains up to `max_batch` pending commands into one group-commit batch.
    pub fn drain_group_commit_batch(&mut self, max_batch: usize) -> Vec<Command> {
        let n = self.pending.len().min(max_batch.max(1));
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(cmd) = self.pending.pop_front() {
                out.push(cmd);
            }
        }
        if !out.is_empty() {
            self.dispatched_batches = self.dispatched_batches.saturating_add(1);
        }
        out
    }
}

/// Configuration for opening or creating a [`ControlDomain`].
#[derive(Clone, Debug)]
pub struct ControlDomainConfig {
    pub identity: ControlIdentity,
    pub retry: RetryConfig,
    pub cut: ControlCutPolicy,
    pub segment_bytes: u64,
    pub initial_layout: Option<LayoutTable>,
}

/// Errors returned by [`ControlDomain`] creation, open, commit, cut, and snapshot install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlStoreError {
    /// Expected control state store is absent on disk; operator must run `replace-node` or `restore` (`O86-1`).
    MissingStateStore {
        detail: String,
    },
    /// Existing control state store disagrees with expected identity or generation; operator must
    /// run `replace-node` or `restore` (`O86-1`).
    MismatchedStateStore {
        detail: String,
    },
    Domain(String),
    Wal(String),
    Redb(String),
    Command(CommandError),
    Snapshot(SnapshotError),
    Disk(DiskError),
    Pressure(PressureRefusal),
    Corrupt(String),
    Latched,
}

impl ControlStoreError {
    pub fn to_fault(&self) -> Fault {
        match self {
            ControlStoreError::MissingStateStore { .. }
            | ControlStoreError::MismatchedStateStore { .. } => {
                Fault::at(Stage::NotCommitted, Cause::FailedClosed)
            }
            ControlStoreError::Latched => Fault::at(Stage::Ambiguous, Cause::Latched),
            ControlStoreError::Corrupt(_) => Fault::at(Stage::NotCommitted, Cause::Corrupt),
            ControlStoreError::Command(e) => e.to_fault(),
            ControlStoreError::Pressure(r) => r.to_fault(),
            _ => Fault::at(Stage::NotCommitted, Cause::FailedClosed),
        }
    }
}

impl fmt::Display for ControlStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingStateStore { detail } => write!(
                f,
                "missing control state store ({detail}); recover with replace-node or restore"
            ),
            Self::MismatchedStateStore { detail } => write!(
                f,
                "mismatched control state store ({detail}); recover with replace-node or restore"
            ),
            Self::Domain(s) => write!(f, "control domain error: {s}"),
            Self::Wal(s) => write!(f, "control WAL error: {s}"),
            Self::Redb(s) => write!(f, "control redb error: {s}"),
            Self::Command(e) => write!(f, "control command error: {e}"),
            Self::Snapshot(e) => write!(f, "control snapshot error: {e}"),
            Self::Disk(e) => write!(f, "control disk error: {e}"),
            Self::Pressure(r) => write!(f, "control disk pressure refusal: {r}"),
            Self::Corrupt(s) => write!(f, "corrupt control store: {s}"),
            Self::Latched => write!(f, "control domain is latched"),
        }
    }
}

impl std::error::Error for ControlStoreError {}

/// Report returned by [`ControlDomain::open_existing`] or [`ControlDomain::install_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlOpenReport {
    pub generation: u64,
    pub cut_index: u64,
    pub applied_index: u64,
    pub replayed_tail_entries: u64,
    pub recovered_from_snapshot: bool,
}

/// Report returned when a PR-4 control cut completes (`O32-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlCutReport {
    pub generation: u64,
    pub cut_index: u64,
    pub cut_term: u64,
    pub tail_commands_sealed: u64,
    pub tail_bytes_sealed: u64,
    pub bytes_submitted: u64,
}

/// Pinned `redb` read transaction held open to exercise worst-case COW page allocation (`I-ctl-1`).
pub struct ControlReadPin {
    _tx: ReadTransaction,
}

// ------------------------------------------------------------------------------------------------
// redb StorageBackend over sp_durablefs::Member (strict LatchPolicy::AnyError + R-18 barrier)
// ------------------------------------------------------------------------------------------------

struct BackendState<M: Member> {
    disk: Option<M>,
    file: Option<M::File>,
    cause: Option<DiskError>,
}

struct BackendShared<M: Member> {
    state: Mutex<BackendState<M>>,
    latched: Arc<AtomicBool>,
}

impl<M: Member> BackendShared<M> {
    fn new(mut disk: M, file: M::File) -> Arc<BackendShared<M>> {
        disk.set_latch_policy(LatchPolicy::AnyError);
        Arc::new(BackendShared {
            state: Mutex::new(BackendState {
                disk: Some(disk),
                file: Some(file),
                cause: None,
            }),
            latched: Arc::new(AtomicBool::new(false)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, BackendState<M>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_latched(&self) -> bool {
        self.latched.load(Ordering::SeqCst)
    }

    fn take_disk(&self) -> Option<M> {
        let mut g = self.lock();
        let state = &mut *g;
        if let (Some(disk), Some(file)) = (state.disk.as_mut(), state.file.take()) {
            disk.close(file);
        }
        state.disk.take()
    }

    fn call<R>(
        &self,
        op: &'static str,
        f: impl FnOnce(&mut M, M::File) -> DiskResult<R>,
    ) -> DiskResult<R> {
        let mut g = self.lock();
        if self.is_latched() {
            return Err(DiskError::Latched);
        }
        let BackendState { disk, file, cause } = &mut *g;
        let (Some(disk), Some(file)) = (disk.as_mut(), *file) else {
            return Err(DiskError::StaleHandle);
        };
        match f(disk, file) {
            Ok(v) => Ok(v),
            Err(e) => {
                self.latched.store(true, Ordering::SeqCst);
                if cause.is_none() {
                    *cause = Some(e.clone());
                }
                if !matches!(e, DiskError::Latched) && disk.gate() == MemberGate::Ready {
                    disk.latch_domain(&format!("control redb {op} failed ({e})\n"));
                }
                Err(e)
            }
        }
    }

    fn sync_barrier(&self, dir: &Path) -> DiskResult<()> {
        self.call("restart barrier", |disk, file| {
            disk.sync_data(file)?;
            for ancestor in dir.ancestors() {
                disk.sync_dir_barrier(ancestor)?;
            }
            Ok(())
        })
    }
}

struct ControlBackend<M: Member>(Arc<BackendShared<M>>);

impl<M: Member> fmt::Debug for ControlBackend<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlBackend")
            .field("latched", &self.0.is_latched())
            .finish()
    }
}

fn to_backend_err(e: DiskError) -> BackendError {
    BackendError::Other(Box::new(e))
}

impl<M> StorageBackend for ControlBackend<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    fn len(&self) -> Result<u64, BackendError> {
        self.0
            .call("len", |disk, file| disk.len(file))
            .map_err(to_backend_err)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0
            .call("read", |disk, file| disk.read_exact_at(file, offset, out))
            .map_err(to_backend_err)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.0
            .call("set_len", |disk, file| disk.set_len(file, len))
            .map_err(to_backend_err)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        self.0
            .call("sync", |disk, file| disk.sync_data(file))
            .map_err(to_backend_err)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.0
            .call("write", |disk, file| disk.write_all_at(file, offset, data))
            .map_err(to_backend_err)
    }

    fn close(&self) -> Result<(), BackendError> {
        let mut g = self.0.lock();
        let state = &mut *g;
        if let (Some(disk), Some(file)) = (state.disk.as_mut(), state.file.take()) {
            disk.close(file);
        }
        Ok(())
    }
}

fn sync_dir_chain<D: Disk>(disk: &mut D, dir: &Path) -> DiskResult<()> {
    for ancestor in dir.ancestors() {
        disk.sync_dir(ancestor)?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// ControlStore (two-phase redb database with named per-record tables)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct MetaHeader {
    revision: u64,
    applied_term: u64,
    applied_index: u64,
    cut_term: u64,
    cut_index: u64,
    exclusion_floor: u64,
    last_admission_seq: u64,
    last_admitted_at_ns: i64,
    next_outbox_seq: u64,
    tail_bytes: u64,
}

impl MetaHeader {
    fn from_state(
        state: &ControlState,
        cut_term: u64,
        cut_index: u64,
        tail_bytes: u64,
    ) -> MetaHeader {
        MetaHeader {
            revision: state.revision(),
            applied_term: state.applied_term(),
            applied_index: state.applied_index(),
            cut_term,
            cut_index,
            exclusion_floor: state.retry().exclusion_floor(),
            last_admission_seq: state.last_admission_seq(),
            last_admitted_at_ns: state.last_admitted_at_ns(),
            next_outbox_seq: state.next_outbox_seq,
            tail_bytes,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&self.applied_term.to_le_bytes());
        out.extend_from_slice(&self.applied_index.to_le_bytes());
        out.extend_from_slice(&self.cut_term.to_le_bytes());
        out.extend_from_slice(&self.cut_index.to_le_bytes());
        out.extend_from_slice(&self.exclusion_floor.to_le_bytes());
        out.extend_from_slice(&self.last_admission_seq.to_le_bytes());
        out.extend_from_slice(&self.last_admitted_at_ns.to_le_bytes());
        out.extend_from_slice(&self.next_outbox_seq.to_le_bytes());
        out.extend_from_slice(&self.tail_bytes.to_le_bytes());
        out
    }

    fn decode(src: &[u8]) -> Result<MetaHeader, CommandError> {
        let mut pos = 0usize;
        let revision = read_u64(src, &mut pos)?;
        let applied_term = read_u64(src, &mut pos)?;
        let applied_index = read_u64(src, &mut pos)?;
        let cut_term = read_u64(src, &mut pos)?;
        let cut_index = read_u64(src, &mut pos)?;
        let exclusion_floor = read_u64(src, &mut pos)?;
        let last_admission_seq = read_u64(src, &mut pos)?;
        let last_admitted_at_ns = read_i64(src, &mut pos)?;
        let next_outbox_seq = read_u64(src, &mut pos)?;
        let tail_bytes = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(MetaHeader {
            revision,
            applied_term,
            applied_index,
            cut_term,
            cut_index,
            exclusion_floor,
            last_admission_seq,
            last_admitted_at_ns,
            next_outbox_seq,
            tail_bytes,
        })
    }
}

struct ControlRedb<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    db: Option<Database>,
    shared: Arc<BackendShared<M>>,
    _child: String,
}

impl<M> ControlRedb<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    fn create_fresh(mut disk: M, child: &str) -> Result<ControlRedb<M>, ControlStoreError> {
        let dir =
            child_dir(&disk.root(), child).map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let db_path = dir.join(DB_FILE);
        let temp_path = dir.join(TEMP_DB_FILE);
        disk.remove_if_exists(&temp_path)
            .map_err(ControlStoreError::Disk)?;
        let file = disk.create(&temp_path).map_err(ControlStoreError::Disk)?;
        let shared = BackendShared::new(disk, file);
        let mut builder = Builder::new();
        builder.set_cache_size(DB_CACHE_BYTES);
        builder.set_check_integrity_on_open(true);
        let db = builder
            .create_with_backend(ControlBackend(shared.clone()))
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        {
            let mut tx = db
                .begin_write()
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            tx.set_durability(Durability::Immediate)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            tx.set_two_phase_commit(true);
            let _ = tx
                .open_table(TBL_META)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_ADMISSION)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_SETTLEMENT)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_RETRY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_BOOK)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_INSTANCE)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_LOGIN)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_LAYOUT)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_AUTHORITY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_OUTBOX)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_RESERVATION)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_QUOTA)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_SERIES)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_SAGA)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_POLICY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_AUDIT)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_EFFECT_HWM)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_PLAN)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_EVALUATION)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_ERASURE)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_REGISTRY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_RULES)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let _ = tx
                .open_table(TBL_WORKFLOW)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            tx.commit()
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        }
        drop(db);
        let mut disk = shared.take_disk().ok_or(ControlStoreError::Latched)?;
        disk.rename(&temp_path, &db_path)
            .map_err(ControlStoreError::Disk)?;
        sync_dir_chain(&mut disk, &dir).map_err(ControlStoreError::Disk)?;
        Self::open_existing(disk, child)
    }

    fn open_existing(mut disk: M, child: &str) -> Result<ControlRedb<M>, ControlStoreError> {
        let dir =
            child_dir(&disk.root(), child).map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let db_path = dir.join(DB_FILE);
        let Some(file) = disk
            .open_if_exists(&db_path)
            .map_err(ControlStoreError::Disk)?
        else {
            return Err(ControlStoreError::MissingStateStore {
                detail: format!("control database `{}` not found", db_path.display()),
            });
        };
        let shared = BackendShared::new(disk, file);
        shared.sync_barrier(&dir).map_err(ControlStoreError::Disk)?;
        let mut builder = Builder::new();
        builder.set_cache_size(DB_CACHE_BYTES);
        builder.set_check_integrity_on_open(true);
        let db = builder
            .create_with_backend(ControlBackend(shared.clone()))
            .map_err(|e| ControlStoreError::Corrupt(format!("redb open failed: {e}")))?;
        Ok(ControlRedb {
            db: Some(db),
            shared,
            _child: child.to_owned(),
        })
    }

    fn db(&self) -> Result<&Database, ControlStoreError> {
        if self.shared.is_latched() {
            return Err(ControlStoreError::Latched);
        }
        self.db.as_ref().ok_or(ControlStoreError::Latched)
    }

    fn pin_reader(&self) -> Result<ControlReadPin, ControlStoreError> {
        let tx = self
            .db()?
            .begin_read()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        Ok(ControlReadPin { _tx: tx })
    }

    fn begin_2pc(&self) -> Result<WriteTransaction, ControlStoreError> {
        let mut tx = self
            .db()?
            .begin_write()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        tx.set_durability(Durability::Immediate)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        tx.set_two_phase_commit(true);
        Ok(tx)
    }

    fn apply_mutations(tx: &WriteTransaction, delta: &WriteDelta) -> Result<(), ControlStoreError> {
        for m in &delta.mutations {
            let def = match m.table {
                TableKind::Admission => TBL_ADMISSION,
                TableKind::Settlement => TBL_SETTLEMENT,
                TableKind::Retry => TBL_RETRY,
                TableKind::Book => TBL_BOOK,
                TableKind::Instance => TBL_INSTANCE,
                TableKind::Login => TBL_LOGIN,
                TableKind::Layout => TBL_LAYOUT,
                TableKind::Authority => TBL_AUTHORITY,
                TableKind::Outbox => TBL_OUTBOX,
                TableKind::Reservation => TBL_RESERVATION,
                TableKind::Quota => TBL_QUOTA,
                TableKind::Series => TBL_SERIES,
                TableKind::Saga => TBL_SAGA,
                TableKind::Policy => TBL_POLICY,
                TableKind::Audit => TBL_AUDIT,
                TableKind::EffectHwm => TBL_EFFECT_HWM,
                TableKind::Plan => TBL_PLAN,
                TableKind::Evaluation => TBL_EVALUATION,
                TableKind::Erasure => TBL_ERASURE,
                TableKind::Registry => TBL_REGISTRY,
                TableKind::Rules => TBL_RULES,
                TableKind::Workflow => TBL_WORKFLOW,
            };
            let mut tbl = tx
                .open_table(def)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            match &m.value {
                Some(v) => {
                    tbl.insert(m.key.as_slice(), v.as_slice())
                        .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
                }
                None => {
                    tbl.remove(m.key.as_slice())
                        .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
                }
            }
        }
        Ok(())
    }

    fn commit_delta(
        &self,
        delta: &WriteDelta,
        header: &MetaHeader,
    ) -> Result<(), ControlStoreError> {
        let tx = self.begin_2pc()?;
        Self::apply_mutations(&tx, delta)?;
        {
            let mut meta = tx
                .open_table(TBL_META)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let encoded = header.encode();
            meta.insert(META_HEADER_KEY, encoded.as_slice())
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        Ok(())
    }

    fn write_full_state(
        &self,
        state: &ControlState,
        cut_term: u64,
        cut_index: u64,
    ) -> Result<(), ControlStoreError> {
        let tx = self.begin_2pc()?;
        {
            let mut t = tx
                .open_table(TBL_ADMISSION)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (rid, rec) in state.admissions().iter() {
                t.insert(rid.as_bytes().as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_SETTLEMENT)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(wid, scope), rec) in state.settlements().iter() {
                let k = SettlementRecord::key_bytes(wid, scope);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_RETRY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (_, rec) in state.retry().iter() {
                let k = RetryRecord::key_bytes(rec.admission_seq);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_BOOK)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(org, bid), rec) in state.books().iter() {
                let k = BookRecord::key_bytes(org, bid);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_INSTANCE)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, rec) in state.instances().iter() {
                t.insert(k.as_bytes(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_LOGIN)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(p, s), rec) in state.logins().iter() {
                let k = LoginRecord::key_bytes(p, s);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_LAYOUT)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, v) in state.layout().encode_all_records() {
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_AUTHORITY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, v) in state.authority().encode_all_records() {
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_OUTBOX)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (seq, rec) in state.outbox().iter() {
                t.insert(seq.to_be_bytes().as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_RESERVATION)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (rid, rec) in state.reservations().iter() {
                let v = rec.encode().map_err(ControlStoreError::Command)?;
                t.insert(rid.as_bytes().as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_QUOTA)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (target, rec) in state.quotas().iter() {
                let k = target.key_bytes();
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_SERIES)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(org, project, sid), rec) in state.series().iter() {
                let k = ProjectSeriesRecord::key_bytes(org, project, sid);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_SAGA)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (op_id, rec) in state.sagas().iter() {
                let v = rec.encode().map_err(ControlStoreError::Command)?;
                t.insert(op_id.as_bytes().as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_POLICY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(org, project, source), rec) in state.policies().iter() {
                let k = SourcePolicyRecord::key_bytes(org, project, source);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_AUDIT)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (seq, rec) in state.audits().iter() {
                let k = AuditRecord::key_bytes(*seq);
                let v = rec.encode().map_err(ControlStoreError::Command)?;
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_EFFECT_HWM)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (group, rec) in state.effect_hwms().iter() {
                t.insert(group.as_bytes().as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_PLAN)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(org, pid), rec) in state.plans().iter() {
                let k = PlanRecord::key_bytes(org, pid);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_EVALUATION)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (&(org, rid, ts), rec) in state.evaluations().iter() {
                let k = EvaluationRecord::key_bytes(org, rid, ts);
                t.insert(k.as_slice(), rec.encode().as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_ERASURE)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, v) in state.erasure().iter_rows() {
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_REGISTRY)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, v) in state.registry().iter_rows() {
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_RULES)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, v) in state.rules().iter_rows() {
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut t = tx
                .open_table(TBL_WORKFLOW)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            for (k, v) in state.workflow().iter_rows() {
                t.insert(k.as_slice(), v.as_slice())
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            }
        }
        {
            let mut meta = tx
                .open_table(TBL_META)
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let header = MetaHeader::from_state(state, cut_term, cut_index, 0).encode();
            meta.insert(META_HEADER_KEY, header.as_slice())
                .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        Ok(())
    }

    fn load_state(
        &self,
        control_group: Id,
        retry_config: RetryConfig,
    ) -> Result<(ControlState, MetaHeader), ControlStoreError> {
        let tx = self
            .db()?
            .begin_read()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?;
        let meta_tbl = tx
            .open_table(TBL_META)
            .map_err(|e| ControlStoreError::Corrupt(format!("missing meta table: {e}")))?;
        let header_bytes = meta_tbl
            .get(META_HEADER_KEY)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .ok_or_else(|| ControlStoreError::Corrupt("missing control meta header".to_owned()))?;
        let header = MetaHeader::decode(header_bytes.value())
            .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;

        let mut state = ControlState::new(control_group, retry_config);
        state.revision = header.revision;
        state.applied_term = header.applied_term;
        state.applied_index = header.applied_index;
        state.last_admission_seq = header.last_admission_seq;
        state.last_admitted_at_ns = header.last_admitted_at_ns;
        state.next_outbox_seq = header.next_outbox_seq;
        state.retry.set_exclusion_floor(header.exclusion_floor);

        for row in tx
            .open_table(TBL_ADMISSION)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.admissions.load(
                AdmissionRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_SETTLEMENT)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.settlements.load(
                SettlementRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_RETRY)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let seq = RetryRecord::decode_key(k.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
            state
                .retry
                .load_record(
                    RetryRecord::decode_with_seq(seq, control_group, v.value())
                        .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
                )
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
        }
        for row in tx
            .open_table(TBL_BOOK)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let (org, bid) = BookRecord::decode_key(k.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
            state.books.load(
                BookRecord::decode_with_key(org, bid, v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_INSTANCE)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.instances.load(
                InstanceRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_LOGIN)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.logins.load(
                LoginRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        let mut layout_rows = Vec::new();
        for row in tx
            .open_table(TBL_LAYOUT)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            layout_rows.push((k.value().to_vec(), v.value().to_vec()));
        }
        if !layout_rows.is_empty() {
            state.layout = LayoutLedger::restore_from_records(&layout_rows)
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
        }
        for row in tx
            .open_table(TBL_AUTHORITY)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state
                .authority
                .load_row(k.value(), v.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
        }
        for row in tx
            .open_table(TBL_OUTBOX)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.outbox.load(
                OutboxRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_RESERVATION)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.reservations.load(
                ReservationRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_QUOTA)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.quotas.load(
                QuotaRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_SERIES)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.series.load(
                ProjectSeriesRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_SAGA)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.sagas.load(
                BarrierSagaRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_POLICY)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.policies.load(
                SourcePolicyRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_AUDIT)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.audits.load(
                AuditRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_EFFECT_HWM)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (_, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state.effect_hwms.load(
                GroupEffectHwmRecord::decode(v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_PLAN)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let (org, pid) = PlanRecord::decode_key(k.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
            state.plans.load(
                PlanRecord::decode_with_key(org, pid, v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_EVALUATION)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            let (org, rid, ts) = EvaluationRecord::decode_key(k.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
            state.evaluations.load(
                EvaluationRecord::decode_with_key(org, rid, ts, v.value())
                    .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?,
            );
        }
        for row in tx
            .open_table(TBL_ERASURE)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state
                .erasure
                .load_row(k.value(), v.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
        }
        for row in tx
            .open_table(TBL_REGISTRY)
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
            .iter()
            .map_err(|e| ControlStoreError::Redb(e.to_string()))?
        {
            let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
            state
                .registry
                .load_row(k.value(), v.value())
                .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
        }
        match tx.open_table(TBL_RULES) {
            Ok(tbl) => {
                for row in tbl
                    .iter()
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?
                {
                    let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
                    state
                        .rules
                        .load_row(k.value(), v.value())
                        .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(ControlStoreError::Redb(e.to_string())),
        }
        match tx.open_table(TBL_WORKFLOW) {
            Ok(tbl) => {
                for row in tbl
                    .iter()
                    .map_err(|e| ControlStoreError::Redb(e.to_string()))?
                {
                    let (k, v) = row.map_err(|e| ControlStoreError::Redb(e.to_string()))?;
                    state
                        .workflow
                        .load_row(k.value(), v.value())
                        .map_err(|e| ControlStoreError::Corrupt(e.to_string()))?;
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(e) => return Err(ControlStoreError::Redb(e.to_string())),
        }
        state.reconcile_audit_hwms();

        Ok((state, header))
    }

    fn close_and_take_disk(mut self) -> Option<M> {
        drop(self.db.take());
        self.shared.take_disk()
    }
}

impl<M> Drop for ControlRedb<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    fn drop(&mut self) {
        drop(self.db.take());
        let _ = self.shared.take_disk();
    }
}

// ------------------------------------------------------------------------------------------------
// Sealed CutMeta record inside each GenerationRoot generation
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct CutMeta {
    generation: u64,
    cut_index: u64,
    cut_term: u64,
    wal_child: String,
    db_child: String,
}

impl CutMeta {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&CUT_META_MAGIC);
        out.extend_from_slice(&CONTROL_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.cut_index.to_le_bytes());
        out.extend_from_slice(&self.cut_term.to_le_bytes());
        crate::command::push_str(&mut out, &self.wal_child);
        crate::command::push_str(&mut out, &self.db_child);
        out
    }

    fn decode(src: &[u8]) -> Result<CutMeta, CommandError> {
        if src.len() < 4 || src[0..4] != CUT_META_MAGIC {
            return Err(CommandError::BadMagic);
        }
        let mut pos = 4usize;
        let ver = read_u16(src, &mut pos)?;
        if ver != CONTROL_FORMAT_VERSION {
            return Err(CommandError::UnknownVersion(ver));
        }
        let generation = read_u64(src, &mut pos)?;
        let cut_index = read_u64(src, &mut pos)?;
        let cut_term = read_u64(src, &mut pos)?;
        let wal_child = crate::command::read_str(src, &mut pos, 64, "wal_child")?;
        let db_child = crate::command::read_str(src, &mut pos, 64, "db_child")?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(CutMeta {
            generation,
            cut_index,
            cut_term,
            wal_child,
            db_child,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// ControlDomain: owns Domain, GenerationRoot, GroupWal, ControlRedb, ControlState, AuthorityPublisher
// ------------------------------------------------------------------------------------------------

/// Durable control write domain owning its own [`sp_durablefs::Domain`], [`GenerationRoot`],
/// [`GroupWal`], `redb` per-record database, [`ControlState`], and PR-5 [`AuthorityPublisher`]
/// (`plan2` Task 2.17, `O32-1`, `O86-1`, `I-ctl-1`, `D7.1-22`).
pub struct ControlDomain<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    domain: Domain<D>,
    probe: DomainDisk<D>,
    root: GenerationRoot<DomainDisk<D>>,
    wal: Option<GroupWal<DomainDisk<D>>>,
    db: Option<ControlRedb<DomainDisk<D>>>,
    config: ControlDomainConfig,
    state: ControlState,
    authority: AuthorityPublisher,
    current_gen: u64,
    cut_index: u64,
    cut_term: u64,
    wal_child: String,
    db_child: String,
    live_cut_meta_path: Option<String>,
    tail_commands: u64,
    tail_bytes: u64,
    pressure: Option<PressureTracker>,
}

/// Return tuple for [`ControlDomain::commit_command_with_effects`] and
/// [`ControlDomain::commit_entry_with_effects`].
pub type CommitWithEffects = (
    Outcome<CommandResult>,
    Vec<ControlEffect>,
    Option<ControlCutReport>,
);

impl<D> ControlDomain<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    /// Creates a fresh control write domain on `disk` at `dir`.
    pub fn create(
        disk: D,
        dir: &Path,
        config: ControlDomainConfig,
    ) -> Result<ControlDomain<D>, ControlStoreError> {
        let domain =
            Domain::open(disk, dir).map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let mut probe = domain.disk();
        probe
            .replace_in_root(CONTROL_IDENTITY_FILE, &config.identity.encode())
            .map_err(|e| ControlStoreError::Domain(format!("write CONTROL_ID: {e}")))?;

        let mut root = GenerationRoot::open(domain.disk(), "control")
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let _ = root
            .current()
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let generation = root
            .next_generation()
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let wal_child = format!("wal-{generation}");
        let db_child = format!("ctl-{generation}");

        let state = match &config.initial_layout {
            Some(layout) => ControlState::with_layout(
                config.identity.control_group,
                config.retry,
                layout.clone(),
            ),
            None => ControlState::new(config.identity.control_group, config.retry),
        };

        let db = ControlRedb::create_fresh(domain.disk(), &db_child)?;
        db.write_full_state(&state, 0, 0)?;

        let mut wal = GroupWal::open(
            domain.disk(),
            &wal_child,
            GroupConfig {
                group: CONTROL_GROUP_ID,
                generation,
                incarnation: config.identity.incarnation,
                segment_bytes: config.segment_bytes,
            },
        )
        .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
        wal.create(0, 0, HardState::default())
            .map_err(|e| ControlStoreError::Wal(e.to_string()))?;

        let cut_meta = CutMeta {
            generation,
            cut_index: 0,
            cut_term: 0,
            wal_child: wal_child.clone(),
            db_child: db_child.clone(),
        };
        root.stage_file(generation, CUT_META_FILE, &cut_meta.encode())
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let pub_meta = Publication {
            cut: 0,
            deny_generation: 0,
            mutable: vec![
                MutableFile {
                    name: wal_child.clone(),
                    incarnation: u128::from(generation),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
                MutableFile {
                    name: db_child.clone(),
                    incarnation: u128::from(generation),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
            ],
            remove: Vec::new(),
        };
        root.commit(generation, None, &pub_meta)
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let live_cut_meta_path = Some(sp_durablefs::sealed_path(generation, CUT_META_FILE));

        Ok(ControlDomain {
            domain,
            probe,
            root,
            wal: Some(wal),
            db: Some(db),
            config,
            state,
            authority: AuthorityPublisher::new(),
            current_gen: generation,
            cut_index: 0,
            cut_term: 0,
            wal_child,
            db_child,
            live_cut_meta_path,
            tail_commands: 0,
            tail_bytes: 0,
            pressure: None,
        })
    }

    /// Opens an existing control write domain, validating `CONTROL_ID`, loading the persistent
    /// `redb` store, and replaying ONLY the WAL tail above the persisted applied index (`O32-1`,
    /// `O86-1`). Refuses missing or mismatched state stores with a typed error naming
    /// `replace-node` or `restore`.
    pub fn open_existing(
        disk: D,
        dir: &Path,
        config: ControlDomainConfig,
    ) -> Result<(ControlDomain<D>, ControlOpenReport), ControlStoreError> {
        let domain =
            Domain::open(disk, dir).map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let mut probe = domain.disk();
        let id_path = probe.root().join(CONTROL_IDENTITY_FILE);
        let id_file = probe
            .open_if_exists(&id_path)
            .map_err(ControlStoreError::Disk)?;
        let Some(id_file) = id_file else {
            return Err(ControlStoreError::MissingStateStore {
                detail: "CONTROL_ID missing on existing voter".to_owned(),
            });
        };
        let len = probe.len(id_file).map_err(ControlStoreError::Disk)? as usize;
        let mut id_bytes = vec![0u8; len];
        probe
            .read_exact_at(id_file, 0, &mut id_bytes)
            .map_err(ControlStoreError::Disk)?;
        probe.close(id_file);
        let stored_id = ControlIdentity::decode(&id_bytes).map_err(|e| {
            ControlStoreError::MismatchedStateStore {
                detail: format!("unreadable CONTROL_ID: {e}"),
            }
        })?;
        if stored_id != config.identity {
            return Err(ControlStoreError::MismatchedStateStore {
                detail: format!(
                    "expected (cluster={}, node={}, inc={}), found (cluster={}, node={}, inc={})",
                    config.identity.cluster_id,
                    config.identity.node_id,
                    config.identity.incarnation,
                    stored_id.cluster_id,
                    stored_id.node_id,
                    stored_id.incarnation,
                ),
            });
        }

        let mut root = GenerationRoot::open(domain.disk(), "control")
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let Some(opened) = root
            .current()
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?
        else {
            return Err(ControlStoreError::MissingStateStore {
                detail: "no live generation in control GenerationRoot".to_owned(),
            });
        };
        let current_gen = opened.generation.generation;
        let cut_meta_sealed = opened
            .generation
            .sealed
            .iter()
            .find(|s| s.path.ends_with(CUT_META_FILE))
            .ok_or_else(|| ControlStoreError::MissingStateStore {
                detail: "CUT_META absent from live generation".to_owned(),
            })?;
        let cut_meta_path = probe.root().join(&cut_meta_sealed.path);
        let cm_file = probe
            .open(&cut_meta_path)
            .map_err(ControlStoreError::Disk)?;
        let cm_len = probe.len(cm_file).map_err(ControlStoreError::Disk)? as usize;
        let mut cm_bytes = vec![0u8; cm_len];
        probe
            .read_exact_at(cm_file, 0, &mut cm_bytes)
            .map_err(ControlStoreError::Disk)?;
        probe.close(cm_file);
        let cut_meta = CutMeta::decode(&cm_bytes)
            .map_err(|e| ControlStoreError::Corrupt(format!("CUT_META decode: {e}")))?;
        if cut_meta.generation != current_gen {
            return Err(ControlStoreError::MismatchedStateStore {
                detail: format!(
                    "CUT_META generation {} does not match live generation {}",
                    cut_meta.generation, current_gen
                ),
            });
        }

        let db = ControlRedb::open_existing(domain.disk(), &cut_meta.db_child)?;
        let (mut state, header) = db.load_state(config.identity.control_group, config.retry)?;
        if header.applied_index < cut_meta.cut_index {
            return Err(ControlStoreError::MismatchedStateStore {
                detail: format!(
                    "control database applied_index {} is behind CUT_META cut_index {}",
                    header.applied_index, cut_meta.cut_index
                ),
            });
        }

        // Verify the active WAL frontier exists before recovery so a missing WAL reports a typed
        // MissingStateStore naming replace-node or restore (O86-1).
        let wal_dir = child_dir(&probe.root(), &cut_meta.wal_child)
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let frontier_path = wal_dir.join("frontier");
        if let Some(ff) = probe
            .open_if_exists(&frontier_path)
            .map_err(ControlStoreError::Disk)?
        {
            probe.close(ff);
        } else {
            return Err(ControlStoreError::MissingStateStore {
                detail: format!("control WAL `{}` not found", frontier_path.display()),
            });
        }

        let mut wal = GroupWal::open(
            domain.disk(),
            &cut_meta.wal_child,
            GroupConfig {
                group: CONTROL_GROUP_ID,
                generation: cut_meta.generation,
                incarnation: config.identity.incarnation,
                segment_bytes: config.segment_bytes,
            },
        )
        .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
        let recovered = wal
            .recover()
            .map_err(|e| ControlStoreError::Wal(e.to_string()))?;

        let (wal_anchor_idx, wal_anchor_term) = recovered.index.anchor();
        if wal_anchor_idx != cut_meta.cut_index || wal_anchor_term != cut_meta.cut_term {
            return Err(ControlStoreError::MismatchedStateStore {
                detail: format!(
                    "control WAL anchor ({wal_anchor_idx}, term {wal_anchor_term}) does not match CUT_META ({}, term {})",
                    cut_meta.cut_index, cut_meta.cut_term
                ),
            });
        }
        let last_wal_idx = recovered.index.last_index();
        if last_wal_idx < state.applied_index() {
            return Err(ControlStoreError::MismatchedStateStore {
                detail: format!(
                    "control WAL last_index {} is behind persisted database applied_index {}",
                    last_wal_idx,
                    state.applied_index()
                ),
            });
        }

        // Replay ONLY certified WAL tail entries above the persisted applied index (PR-4, O32-1).
        let mut replayed_tail_entries = 0u64;
        let tail_commands = recovered.index.len() as u64;
        let mut tail_bytes = if header.cut_index == cut_meta.cut_index {
            header.tail_bytes
        } else {
            0
        };
        let mut combined_delta = WriteDelta::default();
        if last_wal_idx > state.applied_index() {
            let locators = recovered
                .index
                .locators_in(state.applied_index(), last_wal_idx)
                .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
            for loc in locators {
                let frame = wal
                    .read_frame(&loc)
                    .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
                tail_bytes = tail_bytes.saturating_add(frame.payload.len() as u64);
                let entry =
                    ControlEntry::decode(&frame.payload).map_err(ControlStoreError::Command)?;
                let (_, delta, _) = apply_entry(&mut state, &entry);
                combined_delta.mutations.extend(delta.mutations);
                replayed_tail_entries += 1;
            }
        }
        if replayed_tail_entries > 0 {
            let new_header =
                MetaHeader::from_state(&state, cut_meta.cut_term, cut_meta.cut_index, tail_bytes);
            db.commit_delta(&combined_delta, &new_header)?;
        }

        // O41-1 crash safety: if in an erasure era and any superseded `wal-*` / `ctl-*` files
        // still exist on disk (e.g. crash between `root.commit` and file reclamation), force
        // `install_pending_scrub = true` and `scrub_acked = false` so receipts never pass while
        // erased scope bytes may remain in old control files!
        if state.erasure().scrub().erasure_era > 0
            && has_superseded_control_files(&mut probe, &cut_meta.wal_child, &cut_meta.db_child)?
        {
            let mut pending = state.erasure().scrub().clone();
            pending.install_pending_scrub = true;
            pending.scrub_acked = false;
            let _ = state.erasure.put_scrub(pending);
        }

        let report = ControlOpenReport {
            generation: current_gen,
            cut_index: cut_meta.cut_index,
            applied_index: state.applied_index(),
            replayed_tail_entries,
            recovered_from_snapshot: false,
        };

        // PR-5: AuthorityPublisher ALWAYS starts empty after restart until explicit publication!
        Ok((
            ControlDomain {
                domain,
                probe,
                root,
                wal: Some(wal),
                db: Some(db),
                config,
                state,
                authority: AuthorityPublisher::new(),
                current_gen,
                cut_index: cut_meta.cut_index,
                cut_term: cut_meta.cut_term,
                wal_child: cut_meta.wal_child,
                db_child: cut_meta.db_child,
                live_cut_meta_path: Some(cut_meta_sealed.path.clone()),
                tail_commands,
                tail_bytes,
                pressure: None,
            },
            report,
        ))
    }

    pub fn state(&self) -> &ControlState {
        &self.state
    }

    pub fn authority(&self) -> &AuthorityPublisher {
        &self.authority
    }

    pub fn identity(&self) -> &ControlIdentity {
        &self.config.identity
    }

    pub fn last_cut_index(&self) -> u64 {
        self.cut_index
    }

    pub fn current_generation(&self) -> u64 {
        self.current_gen
    }

    pub fn scrub_state(&self) -> &crate::erase::ControlScrubState {
        self.state.erasure().scrub()
    }

    pub fn tail_stats(&self) -> (u64, u64) {
        (self.tail_commands, self.tail_bytes)
    }

    /// Total bytes submitted to the underlying disk so far (`I-ctl-1`).
    pub fn bytes_submitted(&self) -> u64 {
        self.probe.bytes_submitted()
    }

    /// Whether the underlying control write domain has latched failed.
    pub fn is_latched(&self) -> bool {
        self.probe.gate() != MemberGate::Ready
            || self.db.as_ref().is_none_or(|db| db.shared.is_latched())
    }

    /// Attaches a PR-11 [`PressureTracker`] to this control domain (`D12-2`, `D12-15`, `D12-16`).
    /// Performs an initial sample immediately so a failing meter never starts from a false safe reading.
    pub fn attach_pressure_tracker(&mut self, mut tracker: PressureTracker) -> PressureStatus {
        let status = tracker.sample();
        self.pressure = Some(tracker);
        status
    }

    /// Returns the attached [`PressureTracker`], if any.
    pub fn pressure_tracker(&self) -> Option<&PressureTracker> {
        self.pressure.as_ref()
    }

    /// Mutable access to the attached [`PressureTracker`], if any.
    pub fn pressure_tracker_mut(&mut self) -> Option<&mut PressureTracker> {
        self.pressure.as_mut()
    }

    /// Samples the attached pressure meter and returns the updated typed status.
    pub fn sample_pressure(&mut self) -> Option<PressureStatus> {
        self.pressure.as_mut().map(PressureTracker::sample)
    }

    /// Returns the current typed pressure status without polling the meter.
    pub fn pressure_status(&self) -> Option<PressureStatus> {
        self.pressure.as_ref().map(PressureTracker::status)
    }

    /// Whether the attached pressure meter is currently failed (node unready per PR-11).
    pub fn is_unready_due_to_pressure(&self) -> bool {
        self.pressure
            .as_ref()
            .is_some_and(PressureTracker::is_meter_failed)
    }

    /// Commits a telemetry `ReserveAdmission` command gated by PR-11 disk pressure (`D12-2`,
    /// `D12-15`, `D12-16`).
    ///
    /// * At `DenyLow` (90% or meter failure): refuses batches containing `replay_chunk`,
    ///   `profile_chunk`, or `span` before any WAL write or quota charge; admits metrics, logs,
    ///   and other standard signals.
    /// * At `DenyAll` (95%): hard-denies all telemetry reservations before any WAL write or quota
    ///   charge, preserving the consensus and audit reserve.
    pub fn commit_telemetry_reservation(
        &mut self,
        command: Command,
        signals: &[Signal],
        admitted_at_ns: i64,
        term: u64,
    ) -> Result<(Outcome<CommandResult>, Option<ControlCutReport>), ControlStoreError> {
        if !matches!(command.body, Body::ReserveAdmission { .. }) {
            return Err(ControlStoreError::Command(CommandError::InvalidField(
                "expected ReserveAdmission body",
            )));
        }
        if signals.is_empty() {
            return Err(ControlStoreError::Command(CommandError::InvalidField(
                "reservation signals must be non-empty",
            )));
        }
        if let Some(tracker) = self.pressure.as_mut() {
            tracker.sample();
            if let Err(refusal) = crate::reserve::check_reservation_pressure(tracker, signals) {
                return Err(ControlStoreError::Pressure(refusal));
            }
        }
        let next_seq = self.state.last_admission_seq().saturating_add(1);
        let next_index = self.state.applied_index().saturating_add(1);
        let entry = ControlEntry {
            admission_seq: next_seq,
            admitted_at_ns: admitted_at_ns.max(self.state.last_admitted_at_ns()),
            term,
            index: next_index,
            command,
        };
        let (outcome, _effects, cut) = self.commit_entry_inner(entry, true)?;
        Ok((outcome, cut))
    }

    /// Pins a `redb` read transaction on the current control database (`I-ctl-1`).
    pub fn pin_reader(&self) -> Result<ControlReadPin, ControlStoreError> {
        self.db
            .as_ref()
            .ok_or(ControlStoreError::Latched)?
            .pin_reader()
    }

    /// Commits a brand-new `command` and returns its outcome, emitted control effects, and any
    /// triggered PR-4 cut report.
    pub fn commit_command_with_effects(
        &mut self,
        command: Command,
        admitted_at_ns: i64,
        term: u64,
    ) -> Result<CommitWithEffects, ControlStoreError> {
        let next_seq = self.state.last_admission_seq().saturating_add(1);
        let next_index = self.state.applied_index().saturating_add(1);
        let entry = ControlEntry {
            admission_seq: next_seq,
            admitted_at_ns: admitted_at_ns.max(self.state.last_admitted_at_ns()),
            term,
            index: next_index,
            command,
        };
        self.commit_entry_with_effects(entry)
    }

    /// Commits a brand-new `command` by assigning the next monotonic `admission_seq` and log
    /// `index`, appending to the control WAL, applying purely, persisting the per-record delta in
    /// `redb` (2PC), publishing `AuthorityView`, and running a PR-4 cut when due.
    pub fn commit_command(
        &mut self,
        command: Command,
        admitted_at_ns: i64,
        term: u64,
    ) -> Result<(Outcome<CommandResult>, Option<ControlCutReport>), ControlStoreError> {
        let (outcome, _effects, cut) =
            self.commit_command_with_effects(command, admitted_at_ns, term)?;
        Ok((outcome, cut))
    }

    /// Commits a pre-stamped [`ControlEntry`] and returns emitted effects.
    pub fn commit_entry_with_effects(
        &mut self,
        entry: ControlEntry,
    ) -> Result<CommitWithEffects, ControlStoreError> {
        self.commit_entry_inner(entry, false)
    }

    fn commit_entry_inner(
        &mut self,
        entry: ControlEntry,
        is_telemetry_reservation: bool,
    ) -> Result<CommitWithEffects, ControlStoreError> {
        let payload = entry.encode().map_err(ControlStoreError::Command)?;
        let payload_len = payload.len() as u64;
        if !is_telemetry_reservation && let Some(tracker) = self.pressure.as_mut() {
            tracker.sample();
            if matches!(entry.command.body, Body::ReserveAdmission { .. }) {
                if tracker.class() == sp_storage::pressure::PressureClass::DenyAll
                    && let AdmissionDecision::Deny(refusal) = tracker.evaluate_signals(&[])
                {
                    return Err(ControlStoreError::Pressure(refusal));
                }
            } else if let AdmissionDecision::Deny(refusal) = tracker.evaluate_reserved(payload_len)
            {
                return Err(ControlStoreError::Pressure(refusal));
            }
        }
        let wal = self.wal.as_mut().ok_or(ControlStoreError::Latched)?;
        wal.append(vec![Input::Entry {
            index: entry.index,
            term: entry.term,
            payload,
        }])
        .map_err(|e| ControlStoreError::Wal(e.to_string()))?;

        let (outcome, delta, effects) = apply_entry(&mut self.state, &entry);
        let new_tail_bytes = self.tail_bytes.saturating_add(payload_len);
        let header =
            MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, new_tail_bytes);
        self.db
            .as_ref()
            .ok_or(ControlStoreError::Latched)?
            .commit_delta(&delta, &header)?;
        self.authority.publish_from_state(&self.state);

        self.tail_commands += 1;
        self.tail_bytes = new_tail_bytes;

        let cut = if self
            .config
            .cut
            .should_cut(self.tail_commands, self.tail_bytes)
        {
            Some(self.cut_now()?)
        } else {
            None
        };
        Ok((outcome, effects, cut))
    }

    /// Commits a pre-stamped [`ControlEntry`] (used for deterministic replay and retries).
    pub fn commit_entry(
        &mut self,
        entry: ControlEntry,
    ) -> Result<(Outcome<CommandResult>, Option<ControlCutReport>), ControlStoreError> {
        let (outcome, _effects, cut) = self.commit_entry_with_effects(entry)?;
        Ok((outcome, cut))
    }

    /// Group-commits a batch of commands in ONE WAL batch + ONE `redb` 2PC transaction (`D7.1-22`).
    pub fn commit_batch(
        &mut self,
        commands: Vec<Command>,
        admitted_at_ns: i64,
        term: u64,
    ) -> Result<Vec<Outcome<CommandResult>>, ControlStoreError> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::with_capacity(commands.len());
        let mut wal_inputs = Vec::with_capacity(commands.len());
        let base_seq = self.state.last_admission_seq();
        let base_idx = self.state.applied_index();
        let ts = admitted_at_ns.max(self.state.last_admitted_at_ns());
        let mut batch_bytes = 0u64;
        for (offset, command) in commands.into_iter().enumerate() {
            let step = (offset as u64) + 1;
            let entry = ControlEntry {
                admission_seq: base_seq + step,
                admitted_at_ns: ts,
                term,
                index: base_idx + step,
                command,
            };
            let payload = entry.encode().map_err(ControlStoreError::Command)?;
            batch_bytes = batch_bytes.saturating_add(payload.len() as u64);
            wal_inputs.push(Input::Entry {
                index: entry.index,
                term: entry.term,
                payload,
            });
            entries.push(entry);
        }

        if let Some(tracker) = self.pressure.as_mut() {
            tracker.sample();
            let has_telemetry_res = entries
                .iter()
                .any(|e| matches!(e.command.body, Body::ReserveAdmission { .. }));
            let has_reserved_cmd = entries
                .iter()
                .any(|e| !matches!(e.command.body, Body::ReserveAdmission { .. }));
            if has_telemetry_res
                && tracker.class() == sp_storage::pressure::PressureClass::DenyAll
                && let AdmissionDecision::Deny(refusal) = tracker.evaluate_signals(&[])
            {
                return Err(ControlStoreError::Pressure(refusal));
            }
            if has_reserved_cmd
                && let AdmissionDecision::Deny(refusal) = tracker.evaluate_reserved(batch_bytes)
            {
                return Err(ControlStoreError::Pressure(refusal));
            }
        }

        self.wal
            .as_mut()
            .ok_or(ControlStoreError::Latched)?
            .append(wal_inputs)
            .map_err(|e| ControlStoreError::Wal(e.to_string()))?;

        let mut outcomes = Vec::with_capacity(entries.len());
        let mut combined_delta = WriteDelta::default();
        for entry in &entries {
            let (out, delta, _) = apply_entry(&mut self.state, entry);
            outcomes.push(out);
            combined_delta.mutations.extend(delta.mutations);
        }
        let new_tail_bytes = self.tail_bytes.saturating_add(batch_bytes);
        let header =
            MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, new_tail_bytes);
        self.db
            .as_ref()
            .ok_or(ControlStoreError::Latched)?
            .commit_delta(&combined_delta, &header)?;
        self.authority.publish_from_state(&self.state);

        self.tail_commands += entries.len() as u64;
        self.tail_bytes = new_tail_bytes;
        if self
            .config
            .cut
            .should_cut(self.tail_commands, self.tail_bytes)
        {
            let _ = self.cut_now()?;
        }
        Ok(outcomes)
    }

    /// Appends `entry` ONLY to the control WAL without applying it to `redb`, simulating a crash
    /// between WAL certification and metadata apply so reopen tail replay (`O32-1`, `C05-16`) is
    /// exercised directly.
    pub fn append_wal_only_for_crash_tail(
        &mut self,
        entry: ControlEntry,
    ) -> Result<(), ControlStoreError> {
        let payload = entry.encode().map_err(ControlStoreError::Command)?;
        let wal = self.wal.as_mut().ok_or(ControlStoreError::Latched)?;
        wal.append(vec![Input::Entry {
            index: entry.index,
            term: entry.term,
            payload,
        }])
        .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
        Ok(())
    }

    /// Bulk-seeds `count` generic book fixture records (with seeded opaque 128-bit IDs matching
    /// production `Id::random`) in batches of 500 for `I-ctl-1` and `O32-1` cost/cadence tests,
    /// finishing with a clean cut so the WAL tail starts empty.
    pub fn seed_book_fixture(&mut self, org: Id, count: usize) -> Result<(), ControlStoreError> {
        let mut rng = sp_sim::Seed(0x5EED_B00Cu64).rng();
        let mut loaded = 0usize;
        let mut seq = self.state.last_admission_seq();
        let mut idx = self.state.applied_index();
        while loaded < count {
            let n = (count - loaded).min(500);
            let mut delta = WriteDelta::default();
            for _ in 0..n {
                loaded += 1;
                seq += 1;
                idx += 1;
                let book_id = Id::random(&mut rng);
                let cmd_id = Id::random(&mut rng);
                let entry = ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: 1_000 + seq as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: cmd_id,
                        issued_at_ns: 1_000 + seq as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::PutBookRecord {
                            org,
                            book_id,
                            value: vec![0x2Au8; 64],
                        },
                    },
                };
                let (_, d, _) = apply_entry(&mut self.state, &entry);
                delta.mutations.extend(d.mutations);
            }
            let header = MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, 0);
            self.db
                .as_ref()
                .ok_or(ControlStoreError::Latched)?
                .commit_delta(&delta, &header)?;
        }
        let _ = self.cut_now()?;
        Ok(())
    }

    /// Bulk-seeds `count` prior reservation/admission records for `I-ctl-3` / `O46-1` / `O85-1`
    /// cost-scaling tests, finishing with a clean cut so the WAL tail starts empty.
    pub fn seed_reservation_fixture(
        &mut self,
        org: Id,
        project: Id,
        source: Id,
        count: usize,
    ) -> Result<(), ControlStoreError> {
        let mut rng = sp_sim::Seed(0x5EED_AD01u64).rng();
        let mut loaded = 0usize;
        let mut seq = self.state.last_admission_seq();
        let mut idx = self.state.applied_index();
        while loaded < count {
            let n = (count - loaded).min(500);
            let mut delta = WriteDelta::default();
            for _ in 0..n {
                loaded += 1;
                seq += 1;
                idx += 1;
                let res_id = Id::random(&mut rng);
                let batch_id = Id::random(&mut rng);
                let cmd_id = Id::random(&mut rng);
                let entry = ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: 1_000 + seq as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: cmd_id,
                        issued_at_ns: 1_000 + seq as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::ReserveAdmission {
                            reservation_id: res_id,
                            org,
                            project,
                            source,
                            batch_id,
                            batch_hash: [0x11; 32],
                            slot: 0,
                            policy_epoch: 1,
                            admitted_bytes: 64,
                            new_canonical_series_ids: Vec::new(),
                            new_fields_count: 0,
                        },
                    },
                };
                let (_, d, _) = apply_entry(&mut self.state, &entry);
                delta.mutations.extend(d.mutations);
            }
            let header = MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, 0);
            self.db
                .as_ref()
                .ok_or(ControlStoreError::Latched)?
                .commit_delta(&delta, &header)?;
        }
        let _ = self.cut_now()?;
        Ok(())
    }

    /// Bulk-seeds `count` prior settlement records for `I-ctl-3` / `O46-1` cost-scaling tests.
    pub fn seed_settlement_fixture(
        &mut self,
        org: Id,
        count: usize,
    ) -> Result<(), ControlStoreError> {
        let mut rng = sp_sim::Seed(0x5EED_5E77u64).rng();
        let mut loaded = 0usize;
        let mut seq = self.state.last_admission_seq();
        let mut idx = self.state.applied_index();
        while loaded < count {
            let n = (count - loaded).min(500);
            let mut delta = WriteDelta::default();
            for _ in 0..n {
                loaded += 1;
                seq += 1;
                idx += 1;
                let scope = Id::random(&mut rng);
                let cmd_id = Id::random(&mut rng);
                let entry = ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: 1_000 + seq as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: cmd_id,
                        issued_at_ns: 1_000 + seq as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::PutSettlementWindow {
                            window_id: loaded as u64,
                            scope,
                            admitted_bytes: 1024,
                            settled_bytes: 1024,
                            record_count: 10,
                        },
                    },
                };
                let (_, d, _) = apply_entry(&mut self.state, &entry);
                delta.mutations.extend(d.mutations);
            }
            let header = MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, 0);
            self.db
                .as_ref()
                .ok_or(ControlStoreError::Latched)?
                .commit_delta(&delta, &header)?;
        }
        let _ = self.cut_now()?;
        Ok(())
    }

    /// Bulk-seeds `count` prior plan records for `I-ctl-3` / `O46-1` cost-scaling tests.
    pub fn seed_plan_fixture(&mut self, org: Id, count: usize) -> Result<(), ControlStoreError> {
        let mut rng = sp_sim::Seed(0x5EED_91A0u64).rng();
        let mut loaded = 0usize;
        let mut seq = self.state.last_admission_seq();
        let mut idx = self.state.applied_index();
        while loaded < count {
            let n = (count - loaded).min(500);
            let mut delta = WriteDelta::default();
            for _ in 0..n {
                loaded += 1;
                seq += 1;
                idx += 1;
                let plan_id = Id::random(&mut rng);
                let cmd_id = Id::random(&mut rng);
                let entry = ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: 1_000 + seq as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: cmd_id,
                        issued_at_ns: 1_000 + seq as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::PutPlanRecord {
                            org,
                            plan_id,
                            payload_hash: [0x22; 32],
                            cost_units: 100,
                        },
                    },
                };
                let (_, d, _) = apply_entry(&mut self.state, &entry);
                delta.mutations.extend(d.mutations);
            }
            let header = MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, 0);
            self.db
                .as_ref()
                .ok_or(ControlStoreError::Latched)?
                .commit_delta(&delta, &header)?;
        }
        let _ = self.cut_now()?;
        Ok(())
    }

    /// Bulk-seeds `count` prior rule evaluation records for `I-ctl-3` / `O46-1` cost-scaling tests.
    pub fn seed_evaluation_fixture(
        &mut self,
        org: Id,
        count: usize,
    ) -> Result<(), ControlStoreError> {
        let mut rng = sp_sim::Seed(0x5EED_E7A1u64).rng();
        let mut loaded = 0usize;
        let mut seq = self.state.last_admission_seq();
        let mut idx = self.state.applied_index();
        while loaded < count {
            let n = (count - loaded).min(500);
            let mut delta = WriteDelta::default();
            for _ in 0..n {
                loaded += 1;
                seq += 1;
                idx += 1;
                let rule_id = Id::random(&mut rng);
                let cmd_id = Id::random(&mut rng);
                let entry = ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: 1_000 + seq as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: cmd_id,
                        issued_at_ns: 1_000 + seq as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::PutEvaluationRecord {
                            org,
                            rule_id,
                            eval_at_ns: 1_000 + seq as i64,
                            state_tag: 1,
                            value_bits: 42,
                        },
                    },
                };
                let (_, d, _) = apply_entry(&mut self.state, &entry);
                delta.mutations.extend(d.mutations);
            }
            let header = MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, 0);
            self.db
                .as_ref()
                .ok_or(ControlStoreError::Latched)?
                .commit_delta(&delta, &header)?;
        }
        let _ = self.cut_now()?;
        Ok(())
    }

    /// Bulk-seeds `count` prior audit records for `O49-1` append-only delta tests.
    pub fn seed_audit_fixture(
        &mut self,
        org: Id,
        principal: Id,
        count: usize,
    ) -> Result<(), ControlStoreError> {
        let mut rng = sp_sim::Seed(0x5EED_A0D7u64).rng();
        let mut loaded = 0usize;
        let mut seq = self.state.last_admission_seq();
        let mut idx = self.state.applied_index();
        while loaded < count {
            let n = (count - loaded).min(500);
            let mut delta = WriteDelta::default();
            for _ in 0..n {
                loaded += 1;
                seq += 1;
                idx += 1;
                let audit_id = Id::random(&mut rng);
                let cmd_id = Id::random(&mut rng);
                let entry = ControlEntry {
                    admission_seq: seq,
                    admitted_at_ns: 1_000 + seq as i64,
                    term: 1,
                    index: idx,
                    command: Command {
                        id: cmd_id,
                        issued_at_ns: 1_000 + seq as i64,
                        scope: CommandScope::OrgScoped { org },
                        precondition: Precondition::None,
                        body: Body::Audit {
                            audit_id,
                            principal,
                            org,
                            action: AuditAction::ElevatedRead,
                            target_id: org,
                            policy_epoch: 1,
                            outcome_code: 0,
                            request_id: cmd_id,
                            reason: "seed-elevated-read".to_owned(),
                        },
                    },
                };
                let (_, d, _) = apply_entry(&mut self.state, &entry);
                delta.mutations.extend(d.mutations);
            }
            let header = MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, 0);
            self.db
                .as_ref()
                .ok_or(ControlStoreError::Latched)?
                .commit_delta(&delta, &header)?;
        }
        let _ = self.cut_now()?;
        Ok(())
    }

    /// Executes a PR-4 control cut through [`GenerationRoot`]: seals the compact `CUT_META`
    /// checkpoint (O(1) bytes independent of total state!), rotates to a fresh WAL starting at
    /// `(applied_index, applied_term)`, and resets the WAL tail counters (`O32-1`, `I-ctl-1`).
    pub fn cut_now(&mut self) -> Result<ControlCutReport, ControlStoreError> {
        let before_bytes = self.bytes_submitted();
        let cut_index = self.state.applied_index();
        let cut_term = self.state.applied_term();
        let tail_commands_sealed = self.tail_commands;
        let tail_bytes_sealed = self.tail_bytes;

        // Keep manifest segments bounded before publishing (R-24).
        while self.root.manifest_segments() >= MAX_MANIFEST_SEGMENTS / 2 {
            let Some(committed) = self
                .root
                .merge_next(Some(self.current_gen), true)
                .map_err(|e| ControlStoreError::Domain(e.to_string()))?
            else {
                break;
            };
            self.current_gen = committed.generation;
        }

        // Persist updated cut cursor into control_meta (1 key, O(1) cost).
        let header = MetaHeader::from_state(&self.state, cut_term, cut_index, 0);
        self.db
            .as_ref()
            .ok_or(ControlStoreError::Latched)?
            .commit_delta(&WriteDelta::default(), &header)?;

        let next_gen = self
            .root
            .next_generation()
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let new_wal_child = format!("wal-{next_gen}");

        // Create the fresh WAL for the new generation starting at `(cut_index, cut_term)`.
        let mut new_wal = GroupWal::open(
            self.domain.disk(),
            &new_wal_child,
            GroupConfig {
                group: CONTROL_GROUP_ID,
                generation: next_gen,
                incarnation: self.config.identity.incarnation,
                segment_bytes: self.config.segment_bytes,
            },
        )
        .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
        new_wal
            .create(
                cut_index,
                cut_term,
                HardState {
                    term: cut_term,
                    vote: 0,
                    commit: cut_index,
                },
            )
            .map_err(|e| ControlStoreError::Wal(e.to_string()))?;

        let cut_meta = CutMeta {
            generation: next_gen,
            cut_index,
            cut_term,
            wal_child: new_wal_child.clone(),
            db_child: self.db_child.clone(),
        };
        self.root
            .stage_file(next_gen, CUT_META_FILE, &cut_meta.encode())
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;

        let remove = self.live_cut_meta_path.iter().cloned().collect();
        let publication = Publication {
            cut: cut_index,
            deny_generation: 0,
            mutable: vec![
                MutableFile {
                    name: new_wal_child.clone(),
                    incarnation: u128::from(next_gen),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
                MutableFile {
                    name: self.db_child.clone(),
                    incarnation: u128::from(next_gen),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
            ],
            remove,
        };
        self.root
            .commit(next_gen, Some(self.current_gen), &publication)
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;

        // Swap in the new WAL and update generation bookkeeping.
        if let Some(old_wal) = self.wal.take() {
            let _ = old_wal.into_disk();
        }
        self.wal = Some(new_wal);
        self.current_gen = next_gen;
        self.cut_index = cut_index;
        self.cut_term = cut_term;
        self.wal_child = new_wal_child;
        self.live_cut_meta_path = Some(sp_durablefs::sealed_path(next_gen, CUT_META_FILE));
        self.tail_commands = 0;
        self.tail_bytes = 0;

        let bytes_submitted = self.bytes_submitted().saturating_sub(before_bytes);
        Ok(ControlCutReport {
            generation: next_gen,
            cut_index,
            cut_term,
            tail_commands_sealed,
            tail_bytes_sealed,
            bytes_submitted,
        })
    }

    /// Builds a compact, chunked [`ControlSnapshot`] bounded by `chunk_limit` (`O86-1`, `I-ctl-4`).
    pub fn build_snapshot(&self, chunk_limit: usize) -> Result<ControlSnapshot, ControlStoreError> {
        build_control_snapshot(
            self.config.identity.cluster_id,
            self.current_gen,
            &self.state,
            chunk_limit,
        )
        .map_err(ControlStoreError::Snapshot)
    }

    /// Verifies and atomically installs `snapshot` into a brand-new generation (`ctl-<next>` +
    /// `wal-<next>` + `GenerationRoot::commit`), clearing [`AuthorityPublisher`] until the first
    /// post-install publication (`O86-1`, PR-5 `D4-8`). Any validation failure leaves the existing
    /// generation completely untouched.
    pub fn install_snapshot(
        &mut self,
        snapshot: &ControlSnapshot,
    ) -> Result<ControlOpenReport, ControlStoreError> {
        if snapshot.manifest.cluster_id != self.config.identity.cluster_id
            || snapshot.manifest.control_group != self.config.identity.control_group
        {
            return Err(ControlStoreError::MismatchedStateStore {
                detail: "snapshot cluster_id or control_group does not match local identity"
                    .to_owned(),
            });
        }
        let mut restored = verify_and_restore_snapshot(snapshot, self.config.retry)
            .map_err(ControlStoreError::Snapshot)?;

        // O41-1 (`ControlScrubAfterInstall`): installing a snapshot while an erasure era is active
        // (locally or in the restored snapshot) marks `install_pending_scrub = true`, preserves all
        // known erased scopes, and withdraws control's clean/scrubbed acknowledgement until a
        // filtered generation rebuild runs.
        let local_scrub = self.state.erasure().scrub().clone();
        if local_scrub.erasure_era > 0 || restored.erasure().scrub().erasure_era > 0 {
            let mut merged = restored.erasure().scrub().clone();
            merged.erasure_era = merged.erasure_era.max(local_scrub.erasure_era);
            merged.erased_orgs.extend(local_scrub.erased_orgs);
            merged.erased_projects.extend(local_scrub.erased_projects);
            merged.on_control_snapshot_installed();
            let _ = restored.erasure.put_scrub(merged);
        }

        // Keep manifest segments bounded before publishing the new snapshot generation (R-24).
        while self.root.manifest_segments() >= MAX_MANIFEST_SEGMENTS / 2 {
            let Some(committed) = self
                .root
                .merge_next(Some(self.current_gen), true)
                .map_err(|e| ControlStoreError::Domain(e.to_string()))?
            else {
                break;
            };
            self.current_gen = committed.generation;
        }

        let next_gen = self
            .root
            .next_generation()
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let new_wal_child = format!("wal-{next_gen}");
        let new_db_child = format!("ctl-{next_gen}");

        // Clear any leftover unpublished stage from an earlier crashed scrub at `next_gen` so
        // rerun after a crash at `"ctl_scrub_staged"` never fails with `file exists` (`O41-1`).
        self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);

        // Build fresh redb database and fresh WAL in the new generation BEFORE publishing CURRENT.
        let new_db = ControlRedb::create_fresh(self.domain.disk(), &new_db_child)?;
        new_db.write_full_state(&restored, restored.applied_term(), restored.applied_index())?;

        let mut new_wal = GroupWal::open(
            self.domain.disk(),
            &new_wal_child,
            GroupConfig {
                group: CONTROL_GROUP_ID,
                generation: next_gen,
                incarnation: self.config.identity.incarnation,
                segment_bytes: self.config.segment_bytes,
            },
        )
        .map_err(|e| ControlStoreError::Wal(e.to_string()))?;
        new_wal
            .create(
                restored.applied_index(),
                restored.applied_term(),
                HardState {
                    term: restored.applied_term(),
                    vote: 0,
                    commit: restored.applied_index(),
                },
            )
            .map_err(|e| ControlStoreError::Wal(e.to_string()))?;

        let cut_meta = CutMeta {
            generation: next_gen,
            cut_index: restored.applied_index(),
            cut_term: restored.applied_term(),
            wal_child: new_wal_child.clone(),
            db_child: new_db_child.clone(),
        };
        self.root
            .stage_file(next_gen, CUT_META_FILE, &cut_meta.encode())
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;

        let remove = self.live_cut_meta_path.iter().cloned().collect();
        let publication = Publication {
            cut: restored.applied_index(),
            deny_generation: 0,
            mutable: vec![
                MutableFile {
                    name: new_wal_child.clone(),
                    incarnation: u128::from(next_gen),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
                MutableFile {
                    name: new_db_child.clone(),
                    incarnation: u128::from(next_gen),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
            ],
            remove,
        };
        self.root
            .commit(next_gen, Some(self.current_gen), &publication)
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;

        // Atomic cutover succeeded: replace handles, state, and clear AuthorityView (PR-5).
        if let Some(old_wal) = self.wal.take() {
            let _ = old_wal.into_disk();
        }
        if let Some(old_db) = self.db.take() {
            let _ = old_db.close_and_take_disk();
        }
        self.wal = Some(new_wal);
        self.db = Some(new_db);
        self.current_gen = next_gen;
        self.cut_index = restored.applied_index();
        self.cut_term = restored.applied_term();
        self.wal_child = new_wal_child;
        self.db_child = new_db_child;
        self.live_cut_meta_path = Some(sp_durablefs::sealed_path(next_gen, CUT_META_FILE));
        self.tail_commands = 0;
        self.tail_bytes = 0;
        self.state = restored;
        self.authority.on_snapshot_install();

        Ok(ControlOpenReport {
            generation: next_gen,
            cut_index: self.cut_index,
            applied_index: self.state.applied_index(),
            replayed_tail_entries: 0,
            recovered_from_snapshot: true,
        })
    }

    /// Rebuilds the control domain into a fresh filtered generation scrubbed of all erased scopes
    /// (key-prefix filter across scoped ledger tables) and reclaims all superseded `wal-*`,
    /// `ctl-*`, `gen-*`, and `root-*` files so zero erased bytes remain on disk (`O41-1`,
    /// `ControlScrubAfterInstall`).
    pub fn scrub_erased_scopes(
        &mut self,
    ) -> Result<crate::erase::ControlScrubReport, ControlStoreError> {
        self.scrub_erased_scopes_with_crash(&sp_durablefs::NoCrash)
    }

    /// Crash-injectable variant of [`Self::scrub_erased_scopes`] with named crash points:
    /// `"ctl_scrub_staged"`, `"ctl_scrub_root_committed"`, and `"ctl_scrub_reclaimed"` (`O41-1`).
    pub fn scrub_erased_scopes_with_crash(
        &mut self,
        crash: &dyn sp_durablefs::CrashPoints,
    ) -> Result<crate::erase::ControlScrubReport, ControlStoreError> {
        let from_generation = self.current_gen;

        // Work on a cloned state so any failure BEFORE `root.commit` leaves `self.state` untouched.
        let mut next_state = self.state.clone();
        let records_scrubbed = next_state.scrub_erased_scopes();

        // Keep manifest segments bounded before publishing the filtered generation (R-24).
        while self.root.manifest_segments() >= MAX_MANIFEST_SEGMENTS / 2 {
            let Some(committed) = self
                .root
                .merge_next(Some(self.current_gen), true)
                .map_err(|e| ControlStoreError::Domain(e.to_string()))?
            else {
                break;
            };
            self.current_gen = committed.generation;
        }

        let next_gen = self
            .root
            .next_generation()
            .map_err(|e| ControlStoreError::Domain(e.to_string()))?;
        let new_wal_child = format!("wal-{next_gen}");
        let new_db_child = format!("ctl-{next_gen}");

        // Clear any leftover unpublished stage from an earlier crashed scrub at `next_gen` so
        // rerun after a crash at `"ctl_scrub_staged"` never fails with `file exists` (`O41-1`).
        self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);

        // Crash safety (`O41-1`): write `new_db` with `install_pending_scrub = true` and
        // `scrub_acked = false` BEFORE `root.commit`. Only AFTER all superseded `wal-*`/`ctl-*`
        // files are durably removed do we commit the final `on_scrubbed(next_gen)` delta!
        let mut pending_scrub = next_state.erasure().scrub().clone();
        pending_scrub.has_erased_scope = false;
        pending_scrub.install_pending_scrub = true;
        pending_scrub.scrub_acked = false;
        let _ = next_state.erasure.put_scrub(pending_scrub);

        let cut_index = next_state.applied_index();
        let cut_term = next_state.applied_term();

        let new_db = ControlRedb::create_fresh(self.domain.disk(), &new_db_child)?;
        if let Err(e) = new_db.write_full_state(&next_state, cut_term, cut_index) {
            let _ = new_db.close_and_take_disk();
            self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);
            return Err(e);
        }

        let mut new_wal = match GroupWal::open(
            self.domain.disk(),
            &new_wal_child,
            GroupConfig {
                group: CONTROL_GROUP_ID,
                generation: next_gen,
                incarnation: self.config.identity.incarnation,
                segment_bytes: self.config.segment_bytes,
            },
        ) {
            Ok(w) => w,
            Err(e) => {
                let _ = new_db.close_and_take_disk();
                self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);
                return Err(ControlStoreError::Wal(e.to_string()));
            }
        };
        if let Err(e) = new_wal.create(
            cut_index,
            cut_term,
            HardState {
                term: cut_term,
                vote: 0,
                commit: cut_index,
            },
        ) {
            let _ = new_wal.into_disk();
            let _ = new_db.close_and_take_disk();
            self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);
            return Err(ControlStoreError::Wal(e.to_string()));
        }

        let cut_meta = CutMeta {
            generation: next_gen,
            cut_index,
            cut_term,
            wal_child: new_wal_child.clone(),
            db_child: new_db_child.clone(),
        };
        if let Err(e) = self
            .root
            .stage_file(next_gen, CUT_META_FILE, &cut_meta.encode())
        {
            let _ = new_wal.into_disk();
            let _ = new_db.close_and_take_disk();
            self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);
            return Err(ControlStoreError::Domain(e.to_string()));
        }
        crash.hit("ctl_scrub_staged");

        let remove = self.live_cut_meta_path.iter().cloned().collect();
        let publication = Publication {
            cut: cut_index,
            deny_generation: next_state.erasure().scrub().erasure_era,
            mutable: vec![
                MutableFile {
                    name: new_wal_child.clone(),
                    incarnation: u128::from(next_gen),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
                MutableFile {
                    name: new_db_child.clone(),
                    incarnation: u128::from(next_gen),
                    format_version: u32::from(CONTROL_FORMAT_VERSION),
                    initial_state: Vec::new(),
                },
            ],
            remove,
        };
        if let Err(e) = self
            .root
            .commit(next_gen, Some(self.current_gen), &publication)
        {
            let _ = new_wal.into_disk();
            let _ = new_db.close_and_take_disk();
            self.cleanup_failed_scrub_stage(next_gen, &new_wal_child, &new_db_child);
            return Err(ControlStoreError::Domain(e.to_string()));
        }

        if let Some(old_wal) = self.wal.take() {
            let _ = old_wal.into_disk();
        }
        if let Some(old_db) = self.db.take() {
            let _ = old_db.close_and_take_disk();
        }
        self.state = next_state;
        self.wal = Some(new_wal);
        self.db = Some(new_db);
        self.current_gen = next_gen;
        self.cut_index = cut_index;
        self.cut_term = cut_term;
        self.wal_child = new_wal_child.clone();
        self.db_child = new_db_child.clone();
        self.live_cut_meta_path = Some(sp_durablefs::sealed_path(next_gen, CUT_META_FILE));
        self.tail_commands = 0;
        self.tail_bytes = 0;
        self.authority.publish_from_state(&self.state);
        crash.hit("ctl_scrub_root_committed");

        // Reclaim ALL superseded `wal-*`, `ctl-*`, `gen-*`, and `root-*` files so zero erased
        // scope bytes remain anywhere under the control domain directory (`O41-1`).
        let live = self
            .root
            .live_paths()
            .ok_or_else(|| ControlStoreError::Domain("missing live generation paths".to_owned()))?;
        let mut disk = self.domain.disk();
        let base = disk.root();
        let mut files_removed = 0usize;
        let mut dirs_to_sync = std::collections::BTreeSet::new();

        for name in disk.list(&base).map_err(ControlStoreError::Disk)? {
            if name.starts_with("root-") && name != live.root {
                disk.remove_if_exists(&base.join(&name))
                    .map_err(ControlStoreError::Disk)?;
                dirs_to_sync.insert(base.clone());
                files_removed += 1;
            }
        }
        for dir in disk.list_other(&base).map_err(ControlStoreError::Disk)? {
            let dir_path = base.join(&dir);
            let is_superseded_wal = dir.starts_with("wal-") && dir != new_wal_child;
            let is_superseded_ctl = dir.starts_with("ctl-") && dir != new_db_child;
            let is_gen_dir = dir.starts_with("gen-");
            if is_superseded_wal || is_superseded_ctl {
                for fname in disk.list(&dir_path).map_err(ControlStoreError::Disk)? {
                    disk.remove_if_exists(&dir_path.join(&fname))
                        .map_err(ControlStoreError::Disk)?;
                    files_removed += 1;
                }
                dirs_to_sync.insert(dir_path);
                dirs_to_sync.insert(base.clone());
            } else if is_gen_dir {
                for fname in disk.list(&dir_path).map_err(ControlStoreError::Disk)? {
                    let rel = format!("{dir}/{fname}");
                    if !live.sealed.contains(&rel) && !live.manifest.contains(&rel) {
                        disk.remove_if_exists(&dir_path.join(&fname))
                            .map_err(ControlStoreError::Disk)?;
                        dirs_to_sync.insert(dir_path.clone());
                        files_removed += 1;
                    }
                }
            }
        }
        for d in &dirs_to_sync {
            disk.sync_dir(d).map_err(ControlStoreError::Disk)?;
        }
        crash.hit("ctl_scrub_reclaimed");

        // ONLY AFTER all superseded files are durably removed, mark `scrub_acked = true` and
        // `install_pending_scrub = false` durably in `new_db` (`O41-1`).
        let mut done_scrub = self.state.erasure().scrub().clone();
        done_scrub.on_scrubbed(next_gen);
        let (sk, sv) = self.state.erasure.put_scrub(done_scrub);
        let mut delta = WriteDelta::default();
        delta.push_put(TableKind::Erasure, sk, sv);
        let header =
            MetaHeader::from_state(&self.state, self.cut_term, self.cut_index, self.tail_bytes);
        self.db
            .as_ref()
            .ok_or(ControlStoreError::Latched)?
            .commit_delta(&delta, &header)?;

        Ok(crate::erase::ControlScrubReport {
            from_generation,
            to_generation: next_gen,
            records_scrubbed,
            files_removed,
        })
    }

    fn cleanup_failed_scrub_stage(&mut self, next_gen: u64, wal_child: &str, db_child: &str) {
        let _ = self.root.discard(next_gen);
        let mut disk = self.domain.disk();
        let base = disk.root();
        for dir in [wal_child, db_child] {
            let dir_path = base.join(dir);
            if let Ok(files) = disk.list(&dir_path) {
                for f in files {
                    let _ = disk.remove_if_exists(&dir_path.join(&f));
                }
                let _ = disk.sync_dir(&dir_path);
            }
        }
    }

    /// Cleanly closes WAL, `redb`, and `GenerationRoot`, returning the underlying disk `D`.
    pub fn into_disk(mut self) -> Result<D, ControlStoreError> {
        if let Some(wal) = self.wal.take() {
            let _ = wal.into_disk();
        }
        if let Some(db) = self.db.take() {
            let _ = db.close_and_take_disk();
        }
        let _ = self.root.into_disk();
        drop(self.probe);
        self.domain
            .into_disk()
            .map_err(|_| ControlStoreError::Domain("dangling domain handle on close".to_owned()))
    }
}

fn has_superseded_control_files<D>(
    disk: &mut DomainDisk<D>,
    live_wal_child: &str,
    live_db_child: &str,
) -> Result<bool, ControlStoreError>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    let base = disk.root();
    for dir in disk.list_other(&base).map_err(ControlStoreError::Disk)? {
        let is_superseded_wal = dir.starts_with("wal-") && dir != live_wal_child;
        let is_superseded_ctl = dir.starts_with("ctl-") && dir != live_db_child;
        if (is_superseded_wal || is_superseded_ctl)
            && !disk
                .list(&base.join(&dir))
                .map_err(ControlStoreError::Disk)?
                .is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_ledger::{ConditionStatus, RuleKind};
    use crate::table::LedgerTable;
    use crate::workflow_ledger::IssueStatus;
    use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};

    fn test_id(tag: u8, n: u64) -> Id {
        let mut b = [0u8; 16];
        b[0] = tag;
        b[8..16].copy_from_slice(&n.to_be_bytes());
        Id::from_bytes(b).expect("nonzero id")
    }

    // obligation: O84-2, O85-2
    // pending Task 4.7: O108-1
    #[test]
    fn open_existing_upgrades_pre_phase4_redb_without_rules_or_workflow_tables() {
        let ctl = test_id(0xC0, 77);
        let cluster = test_id(0xAA, 77);
        let org = test_id(0x01, 77);
        let project = test_id(0x02, 77);
        let book_id = test_id(0x03, 77);
        let rule_id = test_id(0x20, 77);
        let group_id = test_id(0x21, 77);

        let disk = SimDisk::new(
            DiskConfig::default(),
            Seed(7701),
            Trace::new(SimClock::new(Wall::from_nanos(1_000))),
        );
        let cfg = ControlDomainConfig {
            identity: ControlIdentity::new(cluster, 1, 1, ctl),
            retry: RetryConfig::default(),
            cut: ControlCutPolicy::default(),
            segment_bytes: 8 * 1024 * 1024,
            initial_layout: None,
        };
        let mut dom = ControlDomain::create(disk, Path::new("ctl"), cfg.clone()).expect("create");
        let (out, _) = dom
            .commit_command(
                Command {
                    id: test_id(0x10, 1),
                    issued_at_ns: 1_000,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::PutBookRecord {
                        org,
                        book_id,
                        value: b"pre-phase4-book".to_vec(),
                    },
                },
                1_000,
                1,
            )
            .expect("commit book");
        assert!(matches!(out, Outcome::Applied(_)));
        let db_child = dom.db_child.clone();
        let disk = dom.into_disk().expect("into_disk");

        // Drop `rules_ledger` and `workflow_ledger` from the on-disk `control.redb` to synthesize
        // an exact pre-Phase-4 database file lacking both tables.
        let raw_domain = Domain::open(disk, Path::new("ctl")).expect("reopen domain");
        let redb = ControlRedb::open_existing(raw_domain.disk(), &db_child).expect("open redb");
        {
            let tx = redb.begin_2pc().expect("begin 2pc");
            assert!(tx.delete_table(TBL_RULES).expect("delete rules table"));
            assert!(
                tx.delete_table(TBL_WORKFLOW)
                    .expect("delete workflow table")
            );
            tx.commit().expect("commit table drop");
        }
        let _ = redb.close_and_take_disk();
        let disk = raw_domain.into_disk().ok().expect("release domain");

        // Opening the pre-Phase-4 redb MUST succeed via `TableError::TableDoesNotExist` fallback!
        let (mut upgraded, _) =
            ControlDomain::open_existing(disk, Path::new("ctl"), cfg.clone()).expect("upgrade");
        assert_eq!(
            upgraded.state().books().get(org, book_id).unwrap().value,
            b"pre-phase4-book"
        );
        assert_eq!(upgraded.state().rules().record_count(), 0);
        assert_eq!(upgraded.state().workflow().record_count(), 0);

        // Committing Phase 4 & Phase 5 records lazily creates `TBL_RULES` and `TBL_WORKFLOW`.
        let (out, _) = upgraded
            .commit_command(
                Command {
                    id: test_id(0x10, 2),
                    issued_at_ns: 2_000,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::UpsertRule {
                        org,
                        project,
                        rule_id,
                        kind: RuleKind::Alert,
                        name: "upgraded-rule".to_owned(),
                        profile: "promql-prometheus-3.13.5".to_owned(),
                        expr: "up == 0".to_owned(),
                        interval_ns: 60_000_000_000,
                        for_duration_ns: 0,
                        keep_firing_for_ns: 0,
                        allow_partial: false,
                        enabled: true,
                        labels: Vec::new(),
                        annotations: Vec::new(),
                    },
                },
                2_000,
                1,
            )
            .expect("commit rule");
        assert!(matches!(out, Outcome::Applied(_)));

        let (out, _) = upgraded
            .commit_command(
                Command {
                    id: test_id(0x10, 3),
                    issued_at_ns: 3_000,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::CommitRuleEval {
                        org,
                        project,
                        rule_id,
                        rule_version: 1,
                        eval_at_ns: 3_000,
                        leader_epoch: 1,
                        payload_digest: [0x55; 32],
                        status: ConditionStatus::Firing,
                        since_ns: 3_000,
                        active_series_count: 1,
                        condition_payload: b"ok".to_vec(),
                        outbox_intents: Vec::new(),
                    },
                },
                3_000,
                1,
            )
            .expect("commit rule eval");
        assert!(matches!(out, Outcome::Applied(_)));

        let (out, _) = upgraded
            .commit_command(
                Command {
                    id: test_id(0x10, 4),
                    issued_at_ns: 4_000,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::UpsertIssueGroup {
                        org,
                        project,
                        group_id,
                        fingerprint: [0x66; 32],
                        grouping_version: 1,
                        status: IssueStatus::Open,
                        owner: None,
                        title: "upgraded-issue".to_owned(),
                        seen_at_ns: 4_000,
                        add_occurrences: 1,
                        resolved_in_release: None,
                    },
                },
                4_000,
                1,
            )
            .expect("commit issue");
        assert!(matches!(out, Outcome::Applied(_)));

        let expected_digest = upgraded.state().state_digest();
        let disk = upgraded.into_disk().expect("into_disk");
        let (reopened, _) =
            ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen upgraded");
        assert_eq!(reopened.state().state_digest(), expected_digest);
        assert_eq!(
            reopened.state().books().get(org, book_id).unwrap().value,
            b"pre-phase4-book"
        );
        assert!(
            reopened
                .state()
                .rules()
                .rule(org, project, rule_id)
                .is_some()
        );
        assert!(
            reopened
                .state()
                .workflow()
                .issue_group(org, project, group_id)
                .is_some()
        );
    }
}
