//! The replicated storage engine: wires sans-IO [`ReplicaCore`] to `sp-storage`'s single-WAL-owner
//! [`GroupCore`]/[`GroupRt`], durable metadata [`MetaSide`], immutable [`ViewCell`], PR-5
//! [`AuthorityCell`], Safe ReadIndex release gate, PR-10 non-voter refusal, R-27 node readiness,
//! and multi-group fan-out scan (`plan2` Task 2.16).
//!
//! Covers obligations `D3-6`, `D7.1-20`, `D7.1-21`, `D7.2-6`, `D7.2-8`, `D16-1`, and `R11-2`.
//!
//! # Key invariants
//!
//! * **Single WAL owner (Task 2.11 / 2.16):** [`GroupCore`] owns [`WalCore`]; [`ReplicaCore`]
//!   emits persistence requests and receives certification strictly after `WalEvent::Certified`
//!   (strict PR-2 — no peer message leaves before its entries and hard state are durable).
//! * **No single-voter commit derivation (PR-6, `D3-6`):** commit advances in [`GroupCore`]
//!   exclusively via explicit [`GroupEvent::CommitAdvanced`] driven by [`ReplicaCore`]'s
//!   quorum + locally-persisted `Action::Apply`, in both 1-voter and 3-voter modes.
//! * **Asynchronous Safe ReadIndex release gate (`plan2` Task 2.16):** after `CommitAdvanced` ->
//!   `CommitMeta` -> `PublishView`, the leader schedules an explicit Safe ReadIndex round bound to
//!   `(term, request, applied)` and releases the ACK only while the same owner still holds `term`,
//!   checking domain serving, scope, published deny epoch, and PR-5 [`AuthorityCell`] in the same
//!   owner step.
//! * **Recovery (`D7.1-21`):** open recovers Raft `HardState`, `ConfState`, applied cut, and
//!   uncommitted WAL suffix, replays committed-unapplied entries before serving, and refuses any
//!   log that lost certified entries (`Cause::Corrupt`).
//! * **Fan-out scan (`D7.2-6`):** returns per-shard watermarks; a missing/no-quorum/latched shard
//!   is a typed error unless `caller == ScanCaller::Interactive && allow_partial`, in which case
//!   the result is explicitly marked `partial = true` naming every missing group. Rules
//!   (`ScanCaller::Rule`) never receive a partial result.
//!
//! This module is a pure sans-IO core scanned by `cargo xtask lint-seams` (no `std::fs`,
//! `std::time`, `std::net`, `std::thread`, `std::process`, or ambient randomness).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use raft::eraftpb::{
    ConfChangeSingle, ConfChangeType, ConfChangeV2, ConfState, Entry, EntryType,
    HardState as RaftHardState, SnapshotMetadata,
};
use raft::protocompat::PbMessageExt;
use raft::{Changer, ProgressTracker, StateRole};
use sp_auth::{Permission, Scope, SourceName};
use sp_durablefs::{CrashPoints, Domain, DomainDisk, DurableDisk, Member};
use sp_model::{
    Cause, Ctx, Cursor, Fault, Id, InvalidReason, NormalizedBatch, Outcome, Receipt, Record,
    Refusal, RouteSlot, Signal, SourceClass, Stage,
};
use sp_sim::{Clock, Completion, CompletionId, DiskError, Mono, Wall};
use sp_storage::apply::{
    EntryRef, Staged, decode_conf_change_entry, encode_conf_change_entry, is_raft_internal,
};
use sp_storage::codec::decode_page;
use sp_storage::compact::{
    CompactionOutcome, CompactionPolicy, CompactionReport, PreparedCompaction, SupersededSegment,
    build_compaction_off_owner, plan_compaction,
};
use sp_storage::cut::CutDone;
use sp_storage::deny::{DenyEpoch, DenySet};
use sp_storage::entry::{
    MAX_ENTRY, decode_batch, decode_probe, encode_batch_checked, encoded_batch_len,
};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_cut::{
    LocalCutDecision, LocalCutInput, SuffixProof, prove_suffix_free, select_local_cut,
};
use sp_storage::erase_guard::EraseGuard;
use sp_storage::erase_voter::{
    ErasePhase, LegalHoldCheck, LegalHoldGate, VoterEraseStepOutcome, VoterErasureAck,
    VoterErasureOp, VoterErasureReport, VoterErasureState, load_voter_erasure_state,
    save_voter_erasure_state,
};
use sp_storage::fence_entry::{decode_epoch_barrier, decode_recording_intent};
use sp_storage::group::{
    CutSchedule, Dispatch, GroupCore, GroupCoreConfig, GroupRt, Milestone, OpMeta, ReleaseRequest,
    ReplicatedEntry,
};
use sp_storage::meta::{self, ReceiptKey};
use sp_storage::pressure::{
    AdmissionDecision, PressureClass, PressureRefusal, PressureStatus, PressureTracker,
};
use sp_storage::receipt::{self, ReceiptRequest};
use sp_storage::residual::{HeldReason, ResidualReport};
use sp_storage::segment::{SegRow, decode_row, index_key, is_paged_encoding};
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::{InstalledSnapshot, SnapshotReceiver, StagedSnapshotInstall};
use sp_storage::snapshot_send::{CapturedCut, SnapshotBuildError, SnapshotPinTracker};
use sp_storage::store::{
    GroupStore, MetaSide, OpenReport, Opened, Retired, SharedCrash, StoreConfig, StoreSource,
    group_id, root_fault,
};
use sp_storage::view::{AuthorityCell, RecordSource, View, ViewCell};
use sp_storage::wal::{
    HardState as WalHardState, Locator, WalAction, WalIo, WalIoResult as IoResult,
};
pub use sp_storage::watchdog::{
    DiskOpKind, DiskWatchdog, DomainName, NodeReadiness, OverdueOp, Readiness, UnreadyReason,
    WatchdogConfig, WatchdogOpId, WatchdogStatus,
};

use crate::call::{
    AuthenticatedPeer, AuthorityContext, ForwardedReadExecutor, ForwardedReadMeta,
    ForwardedReadRequest, ForwardedReadResponse, ForwardedReadScope,
    validate_forwarded_read_caller,
};
use crate::errors::{ApplyError, PersistError};
use crate::fence::{FenceCoordinator, FenceOutcome, FenceToken};
use crate::node::{
    Action as ReplicaAction, Event as ReplicaEvent, PeerMessage, ReplicaConfig, ReplicaCore,
};
use crate::reads::{HostedGroups, ReadError, ReadFence, ReadIndexCoalescer};
use crate::seam::TimeoutSource;
use crate::storage::{CacheLimits, ReplicaStorage};

/// Configuration for opening a [`ReplicatedGroup`] over an injected [`DurableDisk`].
#[derive(Clone, Debug)]
pub struct ReplicatedGroupConfig {
    pub slot: RouteSlot,
    pub raft_id: u64,
    /// Initial voter set for a fresh group (1-voter `[1]` for single-host PR-6, or 3-voter `[1,2,3]`).
    pub voters: Vec<u64>,
    pub incarnation: u64,
    pub owner_generation: u64,
    pub segment_bytes: u64,
    pub cut_every: u64,
    pub domain_name: String,
    /// Operator acknowledgement of an uncertain/latched domain after host reboot (R-15).
    pub acknowledge: bool,
}

/// Disk or metadata I/O work emitted by a sans-IO [`ReplicatedGroup`] step for the driver to execute.
#[derive(Debug)]
pub enum GroupIoWork {
    /// One WAL action from `GroupCore`'s single `WalCore`.
    Wal(WalAction),
    /// Durable metadata apply transaction (`applied` cut, outcomes, receipts, deny fences).
    Meta {
        id: CompletionId,
        entries: Vec<EntryRef>,
    },
    /// Segment cut sealing applied rows up to `limit`.
    Cut(u64),
}

/// Observable output events emitted by a [`ReplicatedGroup`] step.
#[derive(Debug)]
pub enum GroupOutEvent {
    /// Peer Raft message released strictly AFTER its Ready was certified in the WAL (PR-2).
    Send { to: u64, message: PeerMessage },
    /// Client operation reply released ONLY after commit + apply + view + Safe ReadIndex + owner gate.
    Reply {
        token: u64,
        outcome: Outcome<Receipt>,
    },
    /// Quorum-confirmed Safe ReadIndex fence satisfied by local durable apply.
    ReadReady { read_id: u64, fence: ReadFence },
    /// Failed Safe ReadIndex request (`Stale`, `UnsupportedSlot`, `QuorumLost`, `Latched`, ...).
    ReadFailed { read_id: u64, error: ReadError },
    /// Leadership fence acquisition or validation outcome (PR-8).
    Fence(FenceOutcome),
    /// Asynchronous snapshot build request for `to` at `request_index`.
    FetchSnapshot { request_index: u64, to: u64 },
    /// Observed Raft leadership or term change.
    LeaderChanged { leader: u64, term: u64 },
    /// The group latched after a persistence or apply failure.
    Latched { reason: String },
    /// Named lifecycle/crash point (`wal_synced`, `meta_committed`, `view_published`, `reply_sent`).
    Point(&'static str),
}

/// Combined output of one sans-IO owner step on a [`ReplicatedGroup`].
#[derive(Debug, Default)]
pub struct StepOutput {
    pub io: Vec<GroupIoWork>,
    pub events: Vec<GroupOutEvent>,
}

/// Captures `GroupRt` dispatch effects into a [`StepOutput`] during a single owner step.
struct StepDispatch<'a> {
    out: &'a mut StepOutput,
    domain_latched: &'a mut bool,
    crash: &'a SharedCrash,
}

impl Dispatch for StepDispatch<'_> {
    fn wal(&mut self, action: WalAction) {
        self.out.io.push(GroupIoWork::Wal(action));
    }

    fn meta(&mut self, id: CompletionId, entries: Vec<EntryRef>) {
        self.out.io.push(GroupIoWork::Meta { id, entries });
    }

    fn cut(&mut self, limit: u64) {
        self.out.io.push(GroupIoWork::Cut(limit));
    }

    fn reply(&mut self, token: u64, outcome: Outcome<Receipt>) {
        if matches!(outcome, Outcome::Applied(_)) {
            self.out.events.push(GroupOutEvent::Point("reply_sent"));
            self.crash.hit("reply_sent");
        }
        self.out
            .events
            .push(GroupOutEvent::Reply { token, outcome });
    }

    fn point(&mut self, name: &'static str) {
        self.out.events.push(GroupOutEvent::Point(name));
        self.crash.hit(name);
    }

    fn latch_domain(&mut self) {
        *self.domain_latched = true;
    }
}

fn wal_to_raft_hs(hs: WalHardState) -> RaftHardState {
    RaftHardState {
        term: hs.term,
        vote: hs.vote,
        commit: hs.commit,
    }
}

fn raft_to_wal_hs(hs: &RaftHardState) -> WalHardState {
    WalHardState {
        term: hs.term,
        vote: hs.vote,
        commit: hs.commit,
    }
}

fn snap_conf_to_raft(cs: &SnapshotConfState) -> ConfState {
    ConfState {
        voters: cs.voters.clone(),
        learners: cs.learners.clone(),
        voters_outgoing: cs.voters_outgoing.clone(),
        learners_next: cs.learners_next.clone(),
        auto_leave: cs.auto_leave,
    }
}

fn wal_entries_to_raft(entries: &[(u64, u64, Locator, Vec<u8>)]) -> Vec<Entry> {
    entries
        .iter()
        .map(|(index, term, _, payload)| {
            if let Some(raw_cc) = decode_conf_change_entry(payload) {
                Entry {
                    entry_type: EntryType::EntryConfChangeV2 as i32,
                    term: *term,
                    index: *index,
                    data: raw_cc.to_vec(),
                    context: Vec::new(),
                    sync_log: false,
                }
            } else {
                Entry {
                    entry_type: EntryType::EntryNormal as i32,
                    term: *term,
                    index: *index,
                    data: payload.clone(),
                    context: Vec::new(),
                    sync_log: false,
                }
            }
        })
        .collect()
}

/// Fallback monotonic clock used when a caller passes `clock: None` to a sans-IO step so
/// `ReadIndexCoalescer` completions (`ReadReady` / `on_applied`) are never silently dropped.
struct FixedMonoClock(Mono);

impl Clock for FixedMonoClock {
    fn now_mono(&self) -> Mono {
        self.0
    }

    fn now_wall(&self) -> Wall {
        Wall::from_nanos(0)
    }
}

fn cc_single(node_id: u64, change_type: ConfChangeType) -> ConfChangeSingle {
    ConfChangeSingle {
        change_type: change_type as i32,
        node_id,
    }
}

/// Replays committed `ConfChangeV2` entries strictly above `anchor_index` up to `applied` onto
/// `base` using `raft-rs`'s real [`Changer`], preserving joint-consensus `voters_outgoing`,
/// `learners_next`, and `auto_leave` across restarts and failing closed (`Cause::Corrupt`) on
/// any corrupt committed configuration change (`D7.1-21`).
fn recover_conf_state(
    base: &ConfState,
    anchor_index: u64,
    entries: &[Entry],
    applied: u64,
) -> Result<(ConfState, u64), Fault> {
    let mut tracker = ProgressTracker::new(256);
    if base.voters_outgoing.is_empty() {
        for &id in &base.voters {
            let (cfg, ch) = Changer::new(&tracker)
                .simple(&[cc_single(id, ConfChangeType::AddNode)])
                .map_err(|_| Fault::from(Cause::Corrupt))?;
            tracker.apply_conf(cfg, ch, anchor_index);
        }
        for &id in &base.learners {
            let (cfg, ch) = Changer::new(&tracker)
                .simple(&[cc_single(id, ConfChangeType::AddLearnerNode)])
                .map_err(|_| Fault::from(Cause::Corrupt))?;
            tracker.apply_conf(cfg, ch, anchor_index);
        }
    } else {
        for &id in &base.voters_outgoing {
            let (cfg, ch) = Changer::new(&tracker)
                .simple(&[cc_single(id, ConfChangeType::AddNode)])
                .map_err(|_| Fault::from(Cause::Corrupt))?;
            tracker.apply_conf(cfg, ch, anchor_index);
        }
        let mut incoming = Vec::new();
        for &id in &base.voters_outgoing {
            incoming.push(cc_single(id, ConfChangeType::RemoveNode));
        }
        for &id in &base.voters {
            incoming.push(cc_single(id, ConfChangeType::AddNode));
        }
        for &id in &base.learners {
            incoming.push(cc_single(id, ConfChangeType::AddLearnerNode));
        }
        for &id in &base.learners_next {
            incoming.push(cc_single(id, ConfChangeType::AddLearnerNode));
        }
        let (cfg, ch) = Changer::new(&tracker)
            .enter_joint(base.auto_leave, &incoming)
            .map_err(|_| Fault::from(Cause::Corrupt))?;
        tracker.apply_conf(cfg, ch, anchor_index);
    }

    let mut rev = 1u64;
    for e in entries {
        if e.index <= anchor_index {
            continue;
        }
        if e.index > applied {
            break;
        }
        if e.get_entry_type() != EntryType::EntryConfChangeV2 {
            continue;
        }
        let mut cc = ConfChangeV2::default();
        cc.merge_from_bytes(&e.data)
            .map_err(|_| Fault::from(Cause::Corrupt))?;
        let mut changer = Changer::new(&tracker);
        let (cfg, ch) = if cc.leave_joint() {
            changer.leave_joint()
        } else if let Some(auto_leave) = cc.enter_joint() {
            changer.enter_joint(auto_leave, &cc.changes)
        } else {
            changer.simple(&cc.changes)
        }
        .map_err(|_| Fault::from(Cause::Corrupt))?;
        tracker.apply_conf(cfg, ch, e.index);
        rev = rev.saturating_add(1);
    }
    let mut cs = tracker.conf().to_conf_state();
    cs.voters.sort_unstable();
    cs.learners.sort_unstable();
    cs.voters_outgoing.sort_unstable();
    cs.learners_next.sort_unstable();
    Ok((cs, rev))
}

/// A replicated storage group on one node: combines `ReplicaCore`, single-WAL-owner `GroupRt`,
/// `WalIo`, `MetaSide`, `ViewCell`, `DenyEpoch`, PR-5 `AuthorityCell`, `ReadIndexCoalescer`,
/// `FenceCoordinator`, and the domain lifetime lock.
pub struct ReplicatedGroup<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    slot: RouteSlot,
    group: Id,
    wal_group: u64,
    owner_generation: u64,
    replica: ReplicaCore,
    group_rt: GroupRt,
    wal: WalIo<DomainDisk<X>, SharedCrash>,
    meta: MetaSide<X>,
    source: Arc<StoreSource<X>>,
    cell: Arc<ViewCell>,
    deny: Arc<DenyEpoch>,
    authority: Option<Arc<AuthorityCell>>,
    read_coalescer: ReadIndexCoalescer,
    fence_coord: FenceCoordinator,
    crash: SharedCrash,
    report: OpenReport,
    /// Tracks `(term, assigned_index) -> client_token` for leader proposals awaiting WAL persist.
    pending_proposal_tokens: BTreeMap<(u64, u64), u64>,
    /// Tracks highest WAL index queued into `GroupCore` (used to detect uncommitted suffix truncation).
    queued_wal_last_index: u64,
    /// Pending Raft `Ready` numbers submitted to `GroupCore`'s single WAL owner, in FIFO order.
    pending_wal_readies: VecDeque<u64>,
    /// Quorum-committed `(term, index)` targets waiting for the WAL frontier carrying
    /// `hard_state.commit >= index` to be durably certified before `MetaSide::apply` executes
    /// (preserves `meta_applied <= hard_state.commit <= last_index` across any SIGKILL/crash).
    pending_commit_advances: VecDeque<(u64, u64)>,
    /// Pending Safe ReadIndex rounds scheduled by the ACK release gate: `read_token -> ReleaseRequest`.
    pending_release_reads: BTreeMap<u64, ReleaseRequest>,
    /// Monotonic token allocator for leader ACK Safe ReadIndex rounds (disjoint from coalescer/fence tokens).
    next_release_read_token: u64,
    /// Whether this group holds an uncommitted snapshot installation ready from Raft.
    pending_snapshot_ready: Option<(u64, u64, raft::eraftpb::Snapshot)>,
    /// Last monotonic timestamp observed on any clocked call (fallback so `ReadIndexCoalescer`
    /// never silently drops `ReadReady` / `on_applied` when `clock` is `None`).
    last_mono: Mono,
    /// Sealed segments replaced by local compaction, tracked by weak refs for deferred reclamation.
    compacted_superseded: Vec<SupersededSegment>,
    /// Active readers from file generations superseded by erasure or snapshot install (`O110-8`).
    retired_readers: Vec<Retired<X>>,
    /// Durable per-voter local erasure state machine & erasure debt (`O35-1`, `O35-2`, `O43-1`).
    voter_erasure: VoterErasureState,
    /// Most recent locally withdrawn erasure acknowledgement (e.g. from snapshot install or
    /// delayed matching WAL append), queued for control-plane submission.
    last_withdrawn_ack: Option<VoterErasureAck>,
    /// Held for its R-13 lifetime lock; dropped last.
    domain: Domain<X>,
}

impl<X: DurableDisk + Send + 'static> ReplicatedGroup<X>
where
    X::File: Send + Sync + 'static,
{
    /// Opens (creating or recovering) a replicated group in `dir` on `disk`.
    /// Replays all committed-unapplied entries up to `hard_state.commit` before returning,
    /// recovers Raft `HardState`, `ConfState`, applied cut, and uncommitted WAL suffix, and
    /// refuses any log that lost certified entries (`Cause::Corrupt`, `D7.1-21`).
    pub fn open(
        disk: X,
        dir: &str,
        config: &ReplicatedGroupConfig,
        authority: Option<Arc<AuthorityCell>>,
        timeout_source: Box<dyn TimeoutSource>,
        crash: SharedCrash,
    ) -> Result<(ReplicatedGroup<X>, StepOutput), Fault> {
        let domain = Domain::open(disk, dir).map_err(root_fault)?;
        if config.acknowledge {
            domain.acknowledge_uncertain().map_err(root_fault)?;
        }
        let group = group_id(config.slot);
        let wal_group = sp_storage::store::wal_group_of(&group);
        let store_cfg = StoreConfig {
            slot: config.slot,
            group,
            incarnation: config.incarnation,
            segment_bytes: config.segment_bytes,
            domain: config.domain_name.clone(),
        };
        let Opened {
            wal,
            meta,
            proven,
            log_index,
            segment_summaries,
            source,
            view,
            applied,
            report,
            serving,
            deny: opened_deny,
            wal_entries,
            ..
        } = GroupStore::open_replicated(domain.disk(), &store_cfg, crash.clone(), None)?;

        let raft_entries = wal_entries_to_raft(&wal_entries);
        let (anchor_index, anchor_term) = log_index.anchor();
        let base_conf = match &report.conf_state {
            Some(sc) => snap_conf_to_raft(sc),
            None => ConfState {
                voters: config.voters.clone(),
                ..ConfState::default()
            },
        };
        let (conf_state, conf_revision) =
            recover_conf_state(&base_conf, anchor_index, &raft_entries, applied)?;
        let snap_meta = SnapshotMetadata {
            conf_state: Some(conf_state.clone()),
            index: anchor_index,
            term: anchor_term,
        };
        let raft_hs = wal_to_raft_hs(proven.hard_state);
        let storage = ReplicaStorage::from_recovered(
            snap_meta,
            raft_hs,
            conf_state,
            raft_entries,
            applied,
            CacheLimits::default(),
        )
        .map_err(|_| Fault::from(Cause::Corrupt))?;

        let replica_cfg = ReplicaConfig::new(config.raft_id, wal_group)
            .with_owner_generation(config.owner_generation)
            .with_applied(applied)
            .with_conf_revision(conf_revision);
        let (replica, init_actions) = ReplicaCore::open(replica_cfg, storage, timeout_source)
            .map_err(|_| Fault::from(Cause::Corrupt))?;

        let uncommitted: Vec<(u64, u64, Locator, Vec<u8>)> = wal_entries
            .into_iter()
            .filter(|(idx, _, _, _)| *idx > applied)
            .collect();
        let core = GroupCore::with_wal_state_replicated(
            GroupCoreConfig {
                group,
                incarnation: config.incarnation,
                segment_bytes: config.segment_bytes,
            },
            &proven,
            log_index,
            segment_summaries,
            applied,
            uncommitted,
        );
        let cell = Arc::new(ViewCell::new(view.clone()));
        let schedule = CutSchedule::staggered(config.slot, report.sealed_cut, config.cut_every);
        let (mut group_rt, deny) = GroupRt::new_seeded(
            core,
            cell.clone(),
            view.window.clone(),
            view.segments.clone(),
            opened_deny.clone(),
            serving,
            schedule,
        );
        group_rt.set_authority(authority.clone());

        // Recover durable per-voter local erasure state (`O35-2`, `O43-1`, `O110-8`, `O35-1`).
        // A replaced disk with a different incarnation inherits zero acknowledgements
        // (`ReplacedDiskInheritsNothing`). Reconcile only committed `pending_transition` intents so
        // an unrelated cut or snapshot install can NEVER be misclassified as an erasure switch!
        let mut voter_erasure = match load_voter_erasure_state(&mut meta.disk_handle())? {
            Some(mut loaded)
                if loaded.voter == config.raft_id && loaded.incarnation == config.incarnation =>
            {
                if loaded.reconcile_after_open(report.file_generation) {
                    save_voter_erasure_state(&mut meta.disk_handle(), &loaded)?;
                }
                loaded
            }
            _ => VoterErasureState::new(config.raft_id, config.incarnation, report.file_generation),
        };
        if !opened_deny.is_empty() && voter_erasure.local_deny_epoch == 0 {
            voter_erasure.local_deny_epoch = report.file_generation.max(1);
        }

        let mut rg = ReplicatedGroup {
            slot: config.slot,
            group,
            wal_group,
            owner_generation: config.owner_generation,
            replica,
            group_rt,
            wal,
            meta,
            source,
            cell,
            deny,
            authority,
            read_coalescer: ReadIndexCoalescer::new(wal_group, Some(config.slot.get())),
            fence_coord: FenceCoordinator::new(wal_group),
            crash,
            report,
            pending_proposal_tokens: BTreeMap::new(),
            queued_wal_last_index: proven.last_index,
            pending_wal_readies: VecDeque::new(),
            pending_commit_advances: VecDeque::new(),
            pending_release_reads: BTreeMap::new(),
            next_release_read_token: 200_000,
            pending_snapshot_ready: None,
            last_mono: Mono::from_nanos(0),
            compacted_superseded: Vec::new(),
            retired_readers: Vec::new(),
            voter_erasure,
            last_withdrawn_ack: None,
            domain,
        };
        let mut out = StepOutput::default();
        rg.process_replica_actions(init_actions, None, &mut out);
        Ok((rg, out))
    }

    pub fn slot(&self) -> RouteSlot {
        self.slot
    }

    pub fn group(&self) -> Id {
        self.group
    }

    pub fn wal_group(&self) -> u64 {
        self.wal_group
    }

    pub fn raft_id(&self) -> u64 {
        self.replica.id()
    }

    pub fn role(&self) -> StateRole {
        self.replica.role()
    }

    pub fn term(&self) -> u64 {
        self.replica.term()
    }

    pub fn leader_id(&self) -> u64 {
        self.replica.leader_id()
    }

    pub fn committed_index(&self) -> u64 {
        self.replica.committed_index()
    }

    pub fn applied_index(&self) -> u64 {
        self.replica.applied_index()
    }

    pub fn persisted_index(&self) -> u64 {
        self.group_rt.core().persisted()
    }

    pub fn published_index(&self) -> u64 {
        self.group_rt.core().published()
    }

    pub fn conf_state(&self) -> ConfState {
        self.replica.conf_state()
    }

    pub fn conf_revision(&self) -> u64 {
        self.replica.conf_revision()
    }

    pub fn hard_state(&self) -> WalHardState {
        self.group_rt.core().hard_state()
    }

    pub fn is_latched(&self) -> bool {
        self.replica.is_latched()
            || self.group_rt.core().is_latched()
            || self.source.gate().is_err()
    }

    /// Whether the hung-disk watchdog currently marks this group's write domain hung (transient;
    /// never latched, `D7.1-16`, R-31).
    pub fn is_disk_hung(&self) -> bool {
        self.replica.is_disk_hung()
    }

    pub fn is_serving(&self) -> bool {
        !self.is_latched() && !self.is_disk_hung() && self.replica.is_serving()
    }

    /// Notifies this group's [`ReplicaCore`] whether its write domain is currently hung according
    /// to the disk watchdog (`D7.1-16`, R-31). Never latches the domain.
    pub fn set_disk_hung(&mut self, hung: bool, clock: Option<&dyn Clock>) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        if self.replica.is_disk_hung() != hung {
            let actions = self.replica.on_event(ReplicaEvent::SetDiskHung { hung });
            self.process_replica_actions(actions, clock, &mut out);
            if hung {
                for (read_id, res) in self.read_coalescer.on_disk_hung() {
                    if let Err(error) = res {
                        out.events
                            .push(GroupOutEvent::ReadFailed { read_id, error });
                    }
                }
            }
        }
        out
    }

    /// Synchronizes any write-domain or `GroupCore` latch into [`ReplicaCore`] immediately so a
    /// latched voter ceases campaigning and emitting persistence-dependent responses (`D7.1-29`).
    fn sync_domain_latch(&mut self, clock: Option<&dyn Clock>, out: &mut StepOutput) {
        if self.is_latched() && !self.replica.is_latched() {
            let actions = self.replica.on_event(ReplicaEvent::DomainLatched {
                reason: "write domain latched".to_owned(),
            });
            self.process_replica_actions(actions, clock, out);
        }
    }

    pub fn report(&self) -> &OpenReport {
        &self.report
    }

    pub fn trace(&self) -> &[(u64, Milestone)] {
        self.group_rt.core().trace()
    }

    pub fn view(&self) -> Arc<View> {
        self.cell.current()
    }

    pub fn cell(&self) -> &Arc<ViewCell> {
        &self.cell
    }

    pub fn source(&self) -> &Arc<StoreSource<X>> {
        &self.source
    }

    pub fn deny(&self) -> &Arc<DenyEpoch> {
        &self.deny
    }

    pub fn authority(&self) -> Option<&Arc<AuthorityCell>> {
        self.authority.as_ref()
    }

    pub fn set_authority(&mut self, cell: Option<Arc<AuthorityCell>>) {
        self.authority = cell.clone();
        self.group_rt.set_authority(cell);
    }

    pub fn replica(&self) -> &ReplicaCore {
        &self.replica
    }

    pub fn is_leader(&self) -> bool {
        self.replica.role() == StateRole::Leader
    }

    pub fn conf_members(&self) -> (Vec<u64>, Vec<u64>) {
        let cs = self.replica.conf_state();
        (cs.voters, cs.learners)
    }

    pub fn is_in_joint(&self) -> bool {
        self.replica.is_in_joint()
    }

    pub fn peer_match_index(&self, peer_id: u64) -> Option<u64> {
        self.replica.peer_match_index(peer_id)
    }

    /// Proposes adding `learner_id` via [`crate::membership::MembershipController`] and processes
    /// the emitted Raft actions through this group's single WAL owner.
    pub fn propose_add_learner(
        &mut self,
        controller: &mut crate::membership::MembershipController,
        token: u64,
        learner_id: u64,
        membership: &crate::snapshot::ControlMembership,
        clock: Option<&dyn Clock>,
    ) -> Result<StepOutput, crate::membership::MembershipError> {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions =
            controller.propose_add_learner(&mut self.replica, token, learner_id, membership)?;
        self.process_replica_actions(actions, clock, &mut out);
        Ok(out)
    }

    /// Proposes replacing `old_voter` with caught-up `new_learner` via joint consensus through
    /// [`crate::membership::MembershipController`] (`D7.2-9`).
    pub fn propose_replace_voter(
        &mut self,
        controller: &mut crate::membership::MembershipController,
        token: u64,
        old_voter: u64,
        new_learner: u64,
        node_of: &BTreeMap<u64, u64>,
        clock: Option<&dyn Clock>,
    ) -> Result<StepOutput, crate::membership::MembershipError> {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = controller.propose_replace_voter_joint(
            &mut self.replica,
            token,
            old_voter,
            new_learner,
            false,
            node_of,
        )?;
        self.process_replica_actions(actions, clock, &mut out);
        Ok(out)
    }

    /// Invokes orphan-joint leave hook on this group (`R-40`).
    pub fn leave_joint_if_stuck(
        &mut self,
        controller: &mut crate::membership::MembershipController,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = controller.on_leader_or_apply(&mut self.replica);
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    pub fn group_rt(&self) -> &GroupRt {
        &self.group_rt
    }

    pub fn meta(&self) -> &MetaSide<X> {
        &self.meta
    }

    pub fn meta_mut(&mut self) -> &mut MetaSide<X> {
        &mut self.meta
    }

    pub fn wal_mut(&mut self) -> &mut WalIo<DomainDisk<X>, SharedCrash> {
        &mut self.wal
    }

    pub fn domain(&self) -> &Domain<X> {
        &self.domain
    }

    pub fn pending_snapshot_ready(&self) -> Option<(u64, u64, &raft::eraftpb::Snapshot)> {
        self.pending_snapshot_ready
            .as_ref()
            .map(|(g, n, s)| (*g, *n, s))
    }

    pub fn take_pending_snapshot_ready(&mut self) -> Option<(u64, u64, raft::eraftpb::Snapshot)> {
        self.pending_snapshot_ready.take()
    }

    fn note_clock(&mut self, clock: Option<&dyn Clock>) {
        if let Some(clk) = clock {
            self.last_mono = clk.now_mono();
        }
    }

    /// Executes one [`GroupIoWork`] item inline against this group's `WalIo` / `MetaSide` and
    /// feeds the resulting completion back into the group, returning any follow-up work/events.
    pub fn execute_io(&mut self, work: GroupIoWork, clock: &dyn Clock) -> StepOutput {
        self.last_mono = clock.now_mono();
        match work {
            GroupIoWork::Wal(action) => {
                let completion = self.wal.execute(&action).unwrap_or(Completion {
                    id: action.id(),
                    result: Err(DiskError::Latched),
                });
                self.on_wal_done(completion, Some(clock))
            }
            GroupIoWork::Meta { id, entries } => {
                let result = self.meta.apply(&entries);
                self.on_meta_done(id, result, Some(clock))
            }
            GroupIoWork::Cut(limit) => {
                let result = self.meta.cut(limit);
                self.on_cut_done(result)
            }
        }
    }

    /// Advances Raft by one logical tick (100 ms).
    pub fn tick(&mut self, clock: Option<&dyn Clock>) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = self.replica.on_event(ReplicaEvent::Tick);
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Campaigns directly (`MsgHup`, used for deterministic single-voter bootstrap or elections).
    pub fn campaign(&mut self, clock: Option<&dyn Clock>) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = self.replica.on_event(ReplicaEvent::Campaign);
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Delivers an authenticated peer Raft message.
    pub fn on_message(&mut self, msg: PeerMessage, clock: Option<&dyn Clock>) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = self.replica.on_event(ReplicaEvent::Message(msg));
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Reports a peer unreachable.
    pub fn on_unreachable(&mut self, peer: u64, clock: Option<&dyn Clock>) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = self.replica.on_event(ReplicaEvent::Unreachable { peer });
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Expires a pending client proposal token cleanly (producing at most one `Ambiguous` reply).
    pub fn on_proposal_deadline(&mut self, token: u64, clock: Option<&dyn Clock>) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = self
            .replica
            .on_event(ReplicaEvent::ProposalDeadline { token });
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Proposes a validated [`NormalizedBatch`] on this voter (refuses immediately with typed
    /// `NotCommitted` if not leader, latched, unauthorized, invalid, or above `MAX_ENTRY`).
    pub fn propose_batch(
        &mut self,
        token: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
        required_control_index: u64,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        if self.is_latched() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Latched),
            });
            return out;
        }
        if self.is_disk_hung() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded)),
            });
            return out;
        }
        if batch.slot != self.slot {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Invalid(InvalidReason::Route)),
            });
            return out;
        }
        let allowed = scope.org() == batch.org
            && scope.principal() == batch.source
            && batch.policy_epoch == scope.policy_epoch().get()
            && scope.allows(batch.project, Permission::TelemetryIngest)
            && !self.deny.denies(batch.org, batch.project);
        if !allowed {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Forbidden),
            });
            return out;
        }
        if encoded_batch_len(batch) > MAX_ENTRY {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::TooLarge),
            });
            return out;
        }
        if let Err(reason) = batch.check() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Invalid(reason)),
            });
            return out;
        }
        let payload = match encode_batch_checked(batch) {
            Ok(p) => p,
            Err(_) => {
                out.events.push(GroupOutEvent::Reply {
                    token,
                    outcome: Outcome::not_committed(Cause::TooLarge),
                });
                return out;
            }
        };
        let meta = OpMeta {
            scope: scope.clone(),
            org: batch.org,
            project: batch.project,
            source: batch.source,
        };
        self.propose_encoded(
            token,
            meta,
            required_control_index,
            payload,
            clock,
            &mut out,
        );
        out
    }

    /// Proposes an already-encoded batch payload through `ReplicaCore` -> single WAL owner `GroupCore`.
    pub fn propose_encoded(
        &mut self,
        token: u64,
        meta: OpMeta,
        required_control_index: u64,
        payload: Vec<u8>,
        clock: Option<&dyn Clock>,
        out: &mut StepOutput,
    ) {
        self.sync_domain_latch(clock, out);
        if self.is_latched() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Latched),
            });
            return;
        }
        if self.is_disk_hung() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded)),
            });
            return;
        }
        self.group_rt
            .register_op(token, meta, required_control_index);
        let term = self.replica.term();
        let last_before = self.replica.last_index();
        let actions = self
            .replica
            .on_event(ReplicaEvent::Propose { token, payload });
        let assigned = self.replica.last_index();
        let refused_now = actions
            .iter()
            .any(|a| matches!(a, ReplicaAction::Reply { token: t, .. } if *t == token));
        if !refused_now && assigned > last_before {
            self.pending_proposal_tokens.insert((term, assigned), token);
        } else {
            self.group_rt.unregister_op(token);
        }
        self.process_replica_actions(actions, clock, out);
    }

    /// Proposes a Raft `ConfChangeV2` membership change through `ReplicaCore`.
    pub fn propose_conf_change(
        &mut self,
        token: u64,
        change: ConfChangeV2,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let actions = self
            .replica
            .on_event(ReplicaEvent::ProposeConfChange { token, change });
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Feeds a WAL action completion back into `GroupCore` and, once a Raft `Ready` batch is
    /// certified, notifies `ReplicaCore` (`Event::Persisted`) so held messages can leave (PR-2).
    pub fn on_wal_done(
        &mut self,
        completion: Completion<IoResult>,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        let mut should_latch_domain = false;
        {
            let mut fx = StepDispatch {
                out: &mut out,
                domain_latched: &mut should_latch_domain,
                crash: &self.crash,
            };
            self.group_rt.on_wal(&mut fx, completion);
        }
        if should_latch_domain {
            self.domain
                .disk()
                .latch_domain("replicated group WAL failed closed");
        }
        if self.group_rt.core().is_latched() || self.source.gate().is_err() {
            if let Some(num) = self.pending_wal_readies.pop_front() {
                let actions = self.replica.on_event(ReplicaEvent::Persisted {
                    generation: self.owner_generation,
                    number: num,
                    result: Err(PersistError::Latched),
                });
                self.pending_wal_readies.clear();
                self.process_replica_actions(actions, clock, &mut out);
            }
            // Guarantee `ReplicaCore` latches even if `pending_wal_readies` was empty or held a
            // ready number `<= certified_ready()` that `handle_persisted` dropped as stale.
            self.sync_domain_latch(clock, &mut out);
            return out;
        }
        let certified = self.group_rt.take_certified_readies();
        for ready_number in certified {
            while let Some(&front) = self.pending_wal_readies.front() {
                if front <= ready_number {
                    self.pending_wal_readies.pop_front();
                } else {
                    break;
                }
            }
            let actions = self.replica.on_event(ReplicaEvent::Persisted {
                generation: self.owner_generation,
                number: ready_number,
                result: Ok(()),
            });
            self.process_replica_actions(actions, clock, &mut out);
        }
        self.drain_durable_commits(&mut out);
        out
    }

    /// Feeds a durable metadata apply completion back into `GroupRt`, publishes the new view,
    /// advances `ReplicaCore`'s durable apply cursor, and schedules explicit Safe ReadIndex release
    /// rounds for any leader-proposed entries awaiting ACK (`plan2` Task 2.16).
    pub fn on_meta_done(
        &mut self,
        id: CompletionId,
        result: Result<Staged, Fault>,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        self.note_clock(clock);
        let mut out = StepOutput::default();
        let applied_cut = result.as_ref().ok().map(|s| s.cut);
        if applied_cut.is_some() {
            out.events.push(GroupOutEvent::Point("meta_committed"));
            self.crash.hit("meta_committed");
        }
        let mut should_latch_domain = false;
        {
            let mut fx = StepDispatch {
                out: &mut out,
                domain_latched: &mut should_latch_domain,
                crash: &self.crash,
            };
            self.group_rt.on_applied(&mut fx, id, result);
        }
        if should_latch_domain {
            self.domain
                .disk()
                .latch_domain("replicated group metadata apply failed closed");
        }
        match applied_cut {
            Some(cut) if !self.is_latched() => {
                let actions = self.replica.on_event(ReplicaEvent::Applied {
                    generation: self.owner_generation,
                    upto: cut,
                    result: Ok(()),
                });
                self.process_replica_actions(actions, clock, &mut out);
                let fallback = FixedMonoClock(self.last_mono);
                let clk: &dyn Clock = clock.unwrap_or(&fallback);
                if !self.is_disk_hung() {
                    for (read_id, res) in self.read_coalescer.on_applied(cut, clk) {
                        match res {
                            Ok(fence) => {
                                out.events.push(GroupOutEvent::ReadReady { read_id, fence });
                            }
                            Err(error) => {
                                out.events
                                    .push(GroupOutEvent::ReadFailed { read_id, error });
                            }
                        }
                    }
                }
                self.schedule_release_rounds(clock, &mut out);
            }
            _ => {
                let actions = self.replica.on_event(ReplicaEvent::Applied {
                    generation: self.owner_generation,
                    upto: 0,
                    result: Err(ApplyError::Latched),
                });
                self.process_replica_actions(actions, clock, &mut out);
            }
        }
        out
    }

    /// Feeds a cut completion back into `GroupRt`.
    pub fn on_cut_done(&mut self, result: Result<Option<CutDone>, Fault>) -> StepOutput {
        let mut out = StepOutput::default();
        let mut should_latch_domain = false;
        {
            let mut fx = StepDispatch {
                out: &mut out,
                domain_latched: &mut should_latch_domain,
                crash: &self.crash,
            };
            self.group_rt.on_cut(&mut fx, result);
        }
        if should_latch_domain {
            self.domain
                .disk()
                .latch_domain("replicated group cut failed closed");
        }
        self.sync_domain_latch(None, &mut out);
        out
    }

    /// Atomically commits a staged snapshot install against this group's `MetaSide`, `WalIo`, and
    /// `StoreSource`, reinstalling `GroupRt` and certifying `ready_number` on success or latching
    /// fail-closed on failure (`D7.1-19`, `D16-1`, `O110-19`, `O35-1`, `O35-2`).
    pub fn commit_snapshot_install(
        &mut self,
        generation: u64,
        ready_number: u64,
        staged: StagedSnapshotInstall<X>,
        clock: Option<&dyn Clock>,
    ) -> Result<(InstalledSnapshot<X>, StepOutput), (Fault, StepOutput)> {
        self.note_clock(clock);
        // Defense-in-depth (`O110-19`): refuse any stale pre-erasure snapshot whose `deny_epoch`
        // is behind this voter's applied deny epoch, even if the transport/caller forgot to wire
        // `SnapshotReceiver::set_local_deny_epoch`! Aborts the staged directory cleanly WITHOUT
        // latching the healthy domain (nothing on `CURRENT` changed).
        if self.voter_erasure.should_refuse_snapshot(staged.deny_epoch) {
            self.meta.abort_snapshot_install(staged);
            return Err((Fault::from(Cause::ReadBehind), StepOutput::default()));
        }

        // Persist durable install intent BEFORE `GenerationRoot::commit` so a crash between
        // `root.commit` and post-install state persistence still increments `install_counter`,
        // withdraws standing acks, and marks local erasure debt on restart (`O35-1`, `O35-2`).
        self.voter_erasure
            .begin_install_intent(staged.file_generation, staged.deny_epoch);
        if let Err(fault) =
            save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)
        {
            self.voter_erasure.clear_pending_transition();
            self.meta.abort_snapshot_install(staged);
            let out = self.on_snapshot_install_failed(generation, ready_number, clock);
            return Err((fault, out));
        }

        match self
            .meta
            .commit_snapshot_install(staged, &mut self.wal, &self.source, &self.crash)
        {
            Ok(installed) => {
                self.retired_readers.retain(|r| r.handles() > 0);
                if installed.retired.handles() > 0 {
                    self.retired_readers.push(installed.retired.clone());
                }
                // Strictly local install accounting (`O35-1`, `O35-2`): increment install counter,
                // withdraw any standing ack, and mark durable erasure debt if in an erasure era.
                let withdrawn = self
                    .voter_erasure
                    .on_snapshot_installed(installed.file_generation, installed.deny_epoch);
                if withdrawn.is_some() {
                    self.last_withdrawn_ack = withdrawn;
                }
                if let Err(fault) =
                    save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)
                {
                    let out = self.on_snapshot_install_failed(generation, ready_number, clock);
                    return Err((fault, out));
                }
                let out = self.on_snapshot_installed(
                    generation,
                    ready_number,
                    &installed.proven,
                    installed.segments.clone(),
                    installed.file_generation,
                    installed.deny.clone(),
                    clock,
                );
                Ok((installed, out))
            }
            Err(fault) => {
                self.voter_erasure.clear_pending_transition();
                let _ = save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure);
                let out = self.on_snapshot_install_failed(generation, ready_number, clock);
                Err((fault, out))
            }
        }
    }

    /// Notifies the group that a snapshot install committed atomically on disk, reinstalling
    /// `GroupRt` and certifying `ready_number` to `ReplicaCore`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_snapshot_installed(
        &mut self,
        generation: u64,
        ready_number: u64,
        proven: &sp_storage::wal::Proven,
        segments: Arc<sp_storage::segment::SegmentSet>,
        era: u64,
        deny_set: Arc<DenySet>,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        self.group_rt
            .reinstall_with_deny(proven, segments, era, deny_set);
        self.queued_wal_last_index = proven.last_index;
        self.pending_wal_readies.retain(|&n| n > ready_number);
        self.pending_commit_advances
            .retain(|&(_, upto)| upto > proven.hard_state.commit);
        let actions = self.replica.on_event(ReplicaEvent::Persisted {
            generation,
            number: ready_number,
            result: Ok(()),
        });
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Fails an in-flight snapshot install (latches `GroupCore`, `Domain`, and `ReplicaCore`).
    pub fn on_snapshot_install_failed(
        &mut self,
        generation: u64,
        ready_number: u64,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        let mut should_latch_domain = false;
        {
            let mut fx = StepDispatch {
                out: &mut out,
                domain_latched: &mut should_latch_domain,
                crash: &self.crash,
            };
            self.group_rt.fail_closed(&mut fx);
        }
        if should_latch_domain {
            self.domain
                .disk()
                .latch_domain("replicated group snapshot install failed closed");
        }
        let actions = self.replica.on_event(ReplicaEvent::Persisted {
            generation,
            number: ready_number,
            result: Err(PersistError::Latched),
        });
        self.process_replica_actions(actions, clock, &mut out);
        self.sync_domain_latch(clock, &mut out);
        out
    }

    /// Enqueues a voter-local Safe ReadIndex fence request (`D7.2-4`, `D7.2-8`, `D7.2-13`).
    pub fn begin_read_fence(
        &mut self,
        hosted: &HostedGroups,
        min_cursor: u64,
        is_latest: bool,
        ctx: Ctx,
        clock: &dyn Clock,
    ) -> Result<(u64, StepOutput), ReadError> {
        self.last_mono = clock.now_mono();
        let mut out = StepOutput::default();
        self.sync_domain_latch(Some(clock), &mut out);
        let read_id = self.read_coalescer.enqueue_read(
            hosted,
            &self.replica,
            min_cursor,
            is_latest,
            ctx,
            clock,
        )?;
        if let Some((_, actions)) = self.read_coalescer.dispatch_if_idle(&mut self.replica) {
            self.process_replica_actions(actions, Some(clock), &mut out);
        }
        Ok((read_id, out))
    }

    /// Polls read-fence deadlines and cancellations.
    pub fn poll_read_deadlines(&mut self, clock: &dyn Clock) -> StepOutput {
        self.last_mono = clock.now_mono();
        let mut out = StepOutput::default();
        self.sync_domain_latch(Some(clock), &mut out);
        let (resolved, actions) = self
            .read_coalescer
            .poll_deadlines_with_core(&mut self.replica, clock);
        for (read_id, res) in resolved {
            match res {
                Ok(fence) => out.events.push(GroupOutEvent::ReadReady { read_id, fence }),
                Err(error) => out
                    .events
                    .push(GroupOutEvent::ReadFailed { read_id, error }),
            }
        }
        self.process_replica_actions(actions, Some(clock), &mut out);
        out
    }

    /// Begins acquiring a PR-8 leadership [`FenceToken`].
    pub fn begin_leadership(
        &mut self,
        clock: Option<&dyn Clock>,
    ) -> Result<(u64, StepOutput), crate::fence::FenceError> {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let (tok, actions) = self.fence_coord.begin_leadership(&mut self.replica)?;
        self.process_replica_actions(actions, clock, &mut out);
        Ok((tok, out))
    }

    /// Begins validating a PR-8 [`FenceToken`] with a fresh Safe ReadIndex round.
    pub fn begin_validate_fence(
        &mut self,
        token: FenceToken,
        clock: Option<&dyn Clock>,
    ) -> Result<(u64, StepOutput), crate::fence::FenceError> {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        let (tok, actions) = self
            .fence_coord
            .begin_validate_fence(&mut self.replica, token)?;
        self.process_replica_actions(actions, clock, &mut out);
        Ok((tok, out))
    }

    /// Looks up a stored receipt strictly AFTER verifying the voter's applied view covers
    /// `fenced_index` (`D7.1-20`, `D7.2-8`), domain gate, PR-5 authority cell, scope, and deny.
    pub fn lookup_receipt_fenced(
        &mut self,
        fenced_index: u64,
        scope: &Scope,
        request: &ReceiptRequest,
        now_wall_ns: u64,
    ) -> Result<Receipt, Fault> {
        if self.is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        self.source.gate()?;
        if request.slot != self.slot {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Route)));
        }
        let view = self.cell.current();
        if view.cut < fenced_index {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let org = scope.org();
        let policy_epoch = scope.policy_epoch().get();
        let deny_before = self.deny.snapshot();
        if scope.principal() != request.source
            || !scope.allows(request.project, Permission::TelemetryIngest)
            || deny_before.denies_project(org, request.project)
            || deny_before
                .org_epoch(org)
                .is_some_and(|ep| ep > policy_epoch)
        {
            return Err(Fault::from(Cause::Forbidden));
        }
        if let Some(auth) = &self.authority {
            auth.check_release(0, org, request.project, policy_epoch)
                .map_err(Fault::from)?;
        }
        let key = receipt::identity_of(org, request)?;
        let found = self.meta.lookup(&key)?;
        // Post-read gate, deny epoch, and PR-5 authority re-check (no TOCTOU).
        self.source.gate()?;
        let deny_after = self.deny.snapshot();
        if deny_after.denies_project(org, request.project)
            || deny_after
                .org_epoch(org)
                .is_some_and(|ep| ep > policy_epoch)
        {
            return Err(Fault::from(Cause::Forbidden));
        }
        if let Some(auth) = &self.authority {
            auth.check_release(0, org, request.project, policy_epoch)
                .map_err(Fault::from)?;
        }
        let Some(stored) = found else {
            return Err(Fault::from(Cause::NotFound));
        };
        if stored.cursor.index > view.cut {
            return Err(Fault::from(Cause::ReadBehind));
        }
        if !receipt::is_live(stored.dedup_until_ns, now_wall_ns) {
            return Err(Fault::from(Cause::NotFound));
        }
        if stored.hash != *request.original_hash.as_bytes() {
            return Err(Fault::from(Cause::Conflict));
        }
        Ok(receipt::from_stored(request.batch, &stored))
    }

    /// Reads authorized rows of this group at or above `fenced_index`, NEVER below it (`D7.2-4`,
    /// `D7.2-6`, `D7.2-8`), checking domain gate, PR-5 authority cell, R-28 scope/source access,
    /// deny, and retention.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_fenced(
        &self,
        fenced_index: u64,
        scope: &Scope,
        projects: &[Id],
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
        now_wall_ns: u64,
    ) -> Result<(Vec<ScannedRow>, ShardWatermark), Fault> {
        self.scan_fenced_with_auth(
            fenced_index,
            &scope,
            projects,
            signal,
            start_ns,
            end_ns,
            now_wall_ns,
        )
    }

    /// Reads authorized rows of this group at or above `fenced_index` for a cert-validated
    /// peer-forwarded read (`D7.2-7`, PR-10), enforcing the exact same domain gate, PR-5 authority
    /// cell, R-28 row/source access, deny-set, and retention checks as [`Self::scan_fenced`].
    #[allow(clippy::too_many_arguments)]
    pub fn scan_fenced_forwarded(
        &self,
        fenced_index: u64,
        scope: &ForwardedReadScope,
        projects: &[Id],
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
        now_wall_ns: u64,
    ) -> Result<(Vec<ScannedRow>, ShardWatermark), Fault> {
        self.scan_fenced_with_auth(
            fenced_index,
            &scope,
            projects,
            signal,
            start_ns,
            end_ns,
            now_wall_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_fenced_with_auth<A: ReadAuthority>(
        &self,
        fenced_index: u64,
        auth_scope: &A,
        projects: &[Id],
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
        now_wall_ns: u64,
    ) -> Result<(Vec<ScannedRow>, ShardWatermark), Fault> {
        if self.is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        self.source.gate()?;
        let view = self.cell.current();
        if view.cut < fenced_index {
            return Err(Fault::from(Cause::ReadBehind));
        }
        if self.source.era() != view.era {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let org = auth_scope.org();
        let policy_epoch = auth_scope.policy_epoch();
        let deny_set = self.deny.snapshot();
        if let Some(auth) = &self.authority {
            if auth.current().is_none() {
                return Err(Fault::from(Cause::ReadBehind));
            }
            for &proj in projects {
                auth.check_release(0, org, proj, policy_epoch)
                    .map_err(Fault::from)?;
            }
        }
        if deny_set.org_epoch(org).is_some_and(|ep| ep > policy_epoch) {
            return Err(Fault::from(Cause::Forbidden));
        }
        for &proj in projects {
            if deny_set.denies_project(org, proj) {
                return Err(Fault::from(Cause::Forbidden));
            }
        }
        let allowed_projects: Vec<Id> = projects
            .iter()
            .copied()
            .filter(|&p| auth_scope.allows(p, required_permission(signal)))
            .collect();
        let mut rows: Vec<(u16, ScannedRow)> = Vec::new();
        let mut visible_last: Option<u64> = None;

        // 1. Sealed segments (with R-28 signal + RestrictedRaw source-grant enforcement; supports
        //    both RowsV1 and typed sealed pages PagesV1 / PagesZstdV1).
        let mut pages: BTreeMap<(usize, u64), Vec<SegRow>> = BTreeMap::new();
        for (seg_ix, seg) in view.segments.segments.iter().enumerate() {
            if seg.header.org != org
                || seg.header.kind != signal
                || !allowed_projects.contains(&seg.header.project)
            {
                continue;
            }
            for entry in &seg.index {
                if !auth_scope.may_read_row(
                    seg.header.project,
                    seg.header.kind,
                    seg.header.source_class,
                    entry.source,
                ) {
                    continue;
                }
                let decoded = if is_paged_encoding(seg.header.encoding) {
                    let page_key = (seg_ix, entry.offset);
                    if let std::collections::btree_map::Entry::Vacant(slot) = pages.entry(page_key)
                    {
                        let bytes =
                            self.source
                                .segment_bytes(&seg.path, entry.offset, entry.len)?;
                        let (ph, decoded_rows) = decode_page(&bytes)?;
                        if ph.kind != seg.header.kind {
                            return Err(Fault::from(Cause::Corrupt));
                        }
                        slot.insert(decoded_rows);
                    }
                    let row = pages[&page_key]
                        .get(entry.row_in_page as usize)
                        .ok_or_else(|| Fault::from(Cause::Corrupt))?;
                    if row.index != entry.index || row.record_no != entry.record_no {
                        return Err(Fault::from(Cause::Corrupt));
                    }
                    row.clone()
                } else {
                    let bytes = self
                        .source
                        .segment_bytes(&seg.path, entry.offset, entry.len)?;
                    decode_row(&bytes)?
                };
                if decoded.record.retain_until_ns <= now_wall_ns
                    || deny_set.hides(org, seg.header.project, signal, decoded.record.time_ns)
                {
                    continue;
                }
                visible_last = Some(visible_last.map_or(decoded.index, |l| l.max(decoded.index)));
                if decoded.record.time_ns >= start_ns && decoded.record.time_ns < end_ns {
                    rows.push((
                        decoded.record_no,
                        ScannedRow {
                            slot: self.slot,
                            group: self.group,
                            index: decoded.index,
                            batch: decoded.batch,
                            project: seg.header.project,
                            time_ns: decoded.record.time_ns,
                            record: decoded.record,
                        },
                    ));
                }
            }
        }

        // 2. Open window (with R-28 signal + RestrictedRaw source-grant enforcement).
        let mut frames: BTreeMap<Locator, NormalizedBatch> = BTreeMap::new();
        for row in view.window.rows() {
            if row.org != org
                || row.kind != signal
                || !allowed_projects.contains(&row.project)
                || row.index > view.cut
                || !auth_scope.may_read_row(row.project, row.kind, row.source_class, row.source)
            {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(v) = frames.entry(row.locator) {
                let payload = self.source.frame(&row.locator)?;
                v.insert(decode_batch(&payload)?);
            }
            let batch = &frames[&row.locator];
            let rec = batch
                .records
                .get(usize::from(row.record))
                .ok_or_else(|| Fault::from(Cause::Corrupt))?;
            if rec.retain_until_ns <= now_wall_ns
                || deny_set.hides(org, row.project, signal, rec.time_ns)
            {
                continue;
            }
            visible_last = Some(visible_last.map_or(row.index, |l| l.max(row.index)));
            if rec.time_ns >= start_ns && rec.time_ns < end_ns {
                rows.push((
                    row.record,
                    ScannedRow {
                        slot: self.slot,
                        group: self.group,
                        index: row.index,
                        batch: row.batch,
                        project: row.project,
                        time_ns: rec.time_ns,
                        record: rec.clone(),
                    },
                ));
            }
        }

        // Post-read gate, era, deny epoch, and PR-5 authority check (rulings R-21, R-29, PR-5).
        self.source.gate()?;
        if self.source.era() != view.era {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let deny_after = self.deny.snapshot();
        if deny_after
            .org_epoch(org)
            .is_some_and(|ep| ep > policy_epoch)
        {
            return Err(Fault::from(Cause::Forbidden));
        }
        for &proj in projects {
            if deny_after.denies_project(org, proj) {
                return Err(Fault::from(Cause::Forbidden));
            }
        }
        if let Some(auth) = &self.authority {
            if auth.current().is_none() {
                return Err(Fault::from(Cause::ReadBehind));
            }
            for &proj in projects {
                auth.check_release(0, org, proj, policy_epoch)
                    .map_err(Fault::from)?;
            }
        }
        rows.sort_by_key(|(ord, r)| (r.time_ns, r.index, *ord));
        let rows: Vec<ScannedRow> = rows.into_iter().map(|(_, r)| r).collect();
        let watermark = ShardWatermark {
            slot: self.slot,
            group: self.group,
            read_index: fenced_index,
            applied_index: view.cut,
            visible_last,
        };
        Ok((rows, watermark))
    }

    /// Runs local compaction Phase 1 off-owner (without any leader term or quorum read, `C05-5`).
    pub fn start_compaction(
        &self,
        policy: CompactionPolicy,
    ) -> Result<Option<PreparedCompaction>, Fault> {
        if self.is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        let view = self.cell.current();
        let deny = self.deny.snapshot();
        let Some(plan) = plan_compaction(&view, deny, policy) else {
            return Ok(None);
        };
        let plan_era = plan.era;
        let source = self.source.clone();
        match build_compaction_off_owner(plan, |path| source.read_full_segment(path)) {
            Ok(prepared) => Ok(Some(prepared)),
            Err(err) if source.era() != plan_era || err.code() == sp_model::Code::Stale => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Runs local compaction Phase 2: atomically publishes the new generation and swaps the live
    /// view without changing `era` or pausing replication (`D7.3-10`).
    pub fn finish_compaction(
        &mut self,
        prepared: PreparedCompaction,
    ) -> Result<Option<CompactionReport>, Fault> {
        if self.is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        let era = self.meta.wal_generation();
        match self.meta.publish_compaction(prepared)? {
            CompactionOutcome::Superseded => Ok(None),
            CompactionOutcome::Done(done) => {
                let done = *done;
                self.group_rt.on_compact(era, &done.removed, &done.added);
                self.compacted_superseded.extend(done.superseded);
                Ok(Some(done.report))
            }
        }
    }

    /// Runs one complete local sealed-segment compaction pass on this voter (`C05-5`, `D7.3-10`).
    pub fn compact_now(
        &mut self,
        policy: CompactionPolicy,
    ) -> Result<Option<CompactionReport>, Fault> {
        let Some(prepared) = self.start_compaction(policy)? else {
            return Ok(None);
        };
        self.finish_compaction(prepared)
    }

    /// Reclaims superseded sealed segments left behind by local compaction once unpinned.
    pub fn reclaim_compacted(&mut self, guard: &dyn EraseGuard) -> Result<usize, Fault> {
        self.meta
            .reclaim_compacted(&self.source, &mut self.compacted_superseded, guard)
    }

    // --------------------------------------------------------------------------------------------
    // Coordinated multi-voter erasure (Task 2.21; O110-8..22, O44-1, O43-1..2, O35-1..2, O74-1..2)
    // --------------------------------------------------------------------------------------------

    /// Returns this voter's durable local erasure state (`D43`: own files only).
    pub fn voter_erasure_state(&self) -> &VoterErasureState {
        &self.voter_erasure
    }

    /// Mutable access to this voter's local erasure state (for test/harness tuning such as defer bound).
    pub fn voter_erasure_state_mut(&mut self) -> &mut VoterErasureState {
        &mut self.voter_erasure
    }

    /// Persists this voter's durable local erasure state to `<domain>/ERASE_STATE` (`O35-2`).
    pub fn save_voter_erasure_state(&self) -> Result<(), Fault> {
        save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)
    }

    /// Takes the most recent locally withdrawn erasure acknowledgement (produced by snapshot
    /// install, delayed matching WAL append, or staged stale snapshot), if any.
    pub fn take_withdrawn_ack(&mut self) -> Option<VoterErasureAck> {
        self.last_withdrawn_ack.take()
    }

    /// Proposes a `SPDN` deny fence entry through `ReplicaCore` so every voter replicates and
    /// applies the logical deny barrier in Raft order (`O44-1`).
    pub fn propose_deny_fence(
        &mut self,
        token: u64,
        fence_payload: Vec<u8>,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        self.sync_domain_latch(clock, &mut out);
        if self.is_latched() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Latched),
            });
            return out;
        }
        if self.is_disk_hung() {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded)),
            });
            return out;
        }
        let actions = self.replica.on_event(ReplicaEvent::Propose {
            token,
            payload: fence_payload,
        });
        self.process_replica_actions(actions, clock, &mut out);
        out
    }

    /// Begins a coordinated local erasure pass for `op` after its deny fence has been applied on
    /// this voter. Refuses Phase 5 entity-mode predicates with typed [`Cause::Unsupported`] and
    /// persists durable local erasure debt (`O110-21`, `O35-2`).
    pub fn begin_voter_erasure(
        &mut self,
        op: VoterErasureOp,
        has_local_matching_bytes: bool,
    ) -> Result<(), Fault> {
        if self.is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        self.voter_erasure
            .on_deny_fence_applied(op, has_local_matching_bytes)?;
        save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)
    }

    /// Builds a [`SnapshotReceiver`] pre-configured with this voter's group, Raft ID, incarnation,
    /// current term/commit frontier, and applied `local_deny_epoch` so stale pre-erasure snapshots
    /// are always rejected (`O110-19`, `NoReintroductionAfterAck`).
    pub fn new_snapshot_receiver(&self) -> SnapshotReceiver {
        let mut rx = SnapshotReceiver::new(
            self.group,
            self.replica.id(),
            self.voter_erasure.incarnation,
            self.replica.term().max(1),
            self.group_rt.core().applied(),
        );
        rx.set_local_deny_epoch(self.voter_erasure.local_deny_epoch);
        rx
    }

    fn effective_leases(&self, caller_leases: &BTreeSet<String>) -> BTreeSet<String> {
        let mut combined = caller_leases.clone();
        for retired in &self.retired_readers {
            combined.extend(retired.held());
        }
        for entry in &self.compacted_superseded {
            if entry.segment.strong_count() > 0 {
                combined.insert(entry.path.clone());
            }
        }
        combined
    }

    /// Advances this voter's local coordinated erasure state machine by one step without ever
    /// blocking admission (`O110-8`, `O110-21`, `O110-22`, `O35-2`, `O43-1`, `O43-2`):
    ///
    /// * Queries `legal_hold_gate` BEFORE any destructive rewrite (`O110-22` fail-closed).
    /// * Proves every WAL suffix entry `(applied, persisted]` free using Task 2.9's pinned header
    ///   (`decode_probe`); defers (`Pending -> Held`) if any entry may match without crossing or
    ///   truncating the suffix.
    /// * Switches generation carrying the proven-free suffix re-bound to `gen + 1`, compacts
    ///   `ReplicaStorage` to `cut + 1`, and drops superseded retained WAL segments.
    /// * Reclaims superseded files & staged stale snapshot directories once unpinned (including
    ///   retired reader handles and pinned `View` segment leases), clears durable `local_debt`
    ///   ONLY if no concurrent debt arrived, and emits a new [`VoterErasureAck`] ONLY when not
    ///   already current (zero idle churn, `O43-2`).
    pub fn step_voter_erasure(
        &mut self,
        legal_hold_gate: &dyn LegalHoldGate,
        guard: &dyn EraseGuard,
        leases: &BTreeSet<String>,
    ) -> Result<VoterEraseStepOutcome, Fault> {
        if self.is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        let Some(op) = self.voter_erasure.active_op else {
            return Ok(VoterEraseStepOutcome::Idle);
        };
        op.predicate.validate_phase2()?;

        // Already cleanly reclaimed with zero remaining debt and no staged stale snapshot dirs.
        if self.voter_erasure.phase == ErasePhase::Reclaimed
            && !self.voter_erasure.local_debt
            && self.voter_erasure.staged_stale_dirs.is_empty()
        {
            if let Some(ack) = self
                .voter_erasure
                .try_build_ack(self.group_rt.core().applied())
            {
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
                return Ok(VoterEraseStepOutcome::Reclaimed {
                    ack: Some(ack),
                    files_removed: 0,
                    debt_cleared: true,
                });
            }
            return Ok(VoterEraseStepOutcome::Idle);
        }

        // Phase `Switched`: reclaim superseded files + any unpinned staged stale snapshot dirs.
        if self.voter_erasure.phase == ErasePhase::Switched {
            let pass_debt_epoch = self.voter_erasure.debt_epoch;
            let effective_leases = self.effective_leases(leases);
            let reclaimed = self.meta.reclaim(self.slot, &effective_leases, guard)?;
            let gone: Vec<String> = reclaimed.removed.iter().map(|f| f.path.clone()).collect();
            if !gone.is_empty() {
                self.source.forget_retired(&gone);
                let gone_set: BTreeSet<&str> = gone.iter().map(String::as_str).collect();
                self.compacted_superseded
                    .retain(|s| !gone_set.contains(s.path.as_str()));
            }
            self.retired_readers.retain(|r| r.handles() > 0);
            let staged_dirs: Vec<String> = self
                .voter_erasure
                .staged_stale_dirs
                .iter()
                .cloned()
                .collect();
            for dir in staged_dirs {
                if !effective_leases.contains(&dir)
                    && self.meta.discard_incoming_snapshot_dir(&dir).is_ok()
                {
                    self.voter_erasure.on_discard_staged_snapshot(&dir);
                }
            }
            let remaining_held = reclaimed.held.len();
            let (wal_base, _) = self.group_rt.core().wal_log_index().anchor();
            let persisted = self.group_rt.core().persisted();
            let live_suffix = self.meta.read_wal_suffix(
                self.group_rt.core().wal_log_index(),
                wal_base,
                persisted,
            )?;
            let live_wal_match = match prove_suffix_free(&op.predicate, &live_suffix)? {
                SuffixProof::ProvenFree { .. } => None,
                SuffixProof::MayMatch { blocking_index, .. } => Some(blocking_index),
            };
            let debt_cleared = self.voter_erasure.on_reclaimed(
                pass_debt_epoch,
                remaining_held,
                live_wal_match.is_some(),
                false,
            );
            if debt_cleared {
                let ack = self
                    .voter_erasure
                    .try_build_ack(self.group_rt.core().applied());
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
                return Ok(VoterEraseStepOutcome::Reclaimed {
                    ack,
                    files_removed: reclaimed.removed.len(),
                    debt_cleared: true,
                });
            }
            save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
            if self.voter_erasure.phase == ErasePhase::Pending {
                return Ok(VoterEraseStepOutcome::Pending {
                    cut: self.voter_erasure.cut_at_switch,
                    blocking_index: live_wal_match.unwrap_or(self.voter_erasure.cut_at_switch),
                    deferred_checks: self.voter_erasure.deferred_checks,
                });
            }
            return Ok(VoterEraseStepOutcome::Switched {
                generation: self.voter_erasure.file_generation,
                cut: self.voter_erasure.cut_at_switch,
                held_files: remaining_held + self.voter_erasure.staged_stale_dirs.len(),
            });
        }

        // Fail-closed legal-hold gate BEFORE any destructive rewrite (`O110-22`, R-42).
        match legal_hold_gate.check_legal_hold(&op.predicate) {
            LegalHoldCheck::Clear { .. } => {}
            LegalHoldCheck::Held {
                hold_id, reason, ..
            } => {
                self.voter_erasure.on_legal_hold_blocked(reason.clone());
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
                return Ok(VoterEraseStepOutcome::HeldByLegalHold { hold_id, reason });
            }
            LegalHoldCheck::AuthorityUnconfirmed { reason } => {
                self.voter_erasure
                    .on_legal_hold_blocked(format!("authority-unconfirmed: {reason}"));
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
                return Ok(VoterEraseStepOutcome::AuthorityUnconfirmed { reason });
            }
        }

        let applied = self.group_rt.core().applied();
        let persisted = self.group_rt.core().persisted();
        let (wal_base, _) = self.group_rt.core().wal_log_index().anchor();
        let suffix =
            self.meta
                .read_wal_suffix(self.group_rt.core().wal_log_index(), applied, persisted)?;
        match select_local_cut(
            &LocalCutInput {
                wal_base,
                wal_last: persisted,
                applied,
                deny_fence_index: op.deny_fence_index,
                predicate: op.predicate,
            },
            &suffix,
        )? {
            LocalCutDecision::NotReady { reason } => Ok(VoterEraseStepOutcome::Held {
                reason: reason.to_owned(),
                blocking_index: None,
            }),
            LocalCutDecision::Deferred {
                cut,
                blocking_index,
                ..
            } => {
                let phase = self.voter_erasure.on_suffix_deferred(blocking_index);
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
                if phase == ErasePhase::Held {
                    Ok(VoterEraseStepOutcome::Held {
                        reason: self
                            .voter_erasure
                            .held_reason
                            .clone()
                            .unwrap_or_else(|| format!("suffix-may-match-at-{blocking_index}")),
                        blocking_index: Some(blocking_index),
                    })
                } else {
                    Ok(VoterEraseStepOutcome::Pending {
                        cut,
                        blocking_index,
                        deferred_checks: self.voter_erasure.deferred_checks,
                    })
                }
            }
            LocalCutDecision::Ready { cut, .. } => {
                let view = self.cell.current();
                let old_era = view.era;
                let hard_state = self.group_rt.core().hard_state();
                let target_generation = self.meta.next_file_generation();
                self.voter_erasure
                    .begin_switch_intent(target_generation, cut);
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;

                let installed = match self.meta.erase_coordinated(
                    &mut self.wal,
                    &self.source,
                    &view.segments,
                    hard_state,
                    cut,
                    op.deny_fence_index,
                    op.deny_epoch,
                    &suffix,
                    &op.predicate,
                    &|| Ok(()),
                    &|_| Ok(()),
                ) {
                    Ok(i) => i,
                    Err(e) => {
                        self.voter_erasure.clear_pending_transition();
                        let _ = save_voter_erasure_state(
                            &mut self.meta.disk_handle(),
                            &self.voter_erasure,
                        );
                        return Err(e);
                    }
                };
                let new_era = installed.era;
                let proven = installed.proven;
                let log_index = installed.log_index.clone();
                let segment_summaries = installed.segment_summaries.clone();
                let carried_suffix = installed.carried_suffix.clone();
                let segments = installed.segments.clone();
                self.retired_readers.retain(|r| r.handles() > 0);
                if installed.retired.handles() > 0 {
                    self.retired_readers.push(installed.retired.clone());
                }
                // Track Weak references to erased/replaced sealed segments so any active pinned
                // `View` reader holding an `Arc<Segment>` prevents reclamation and ack emission
                // until the reader drops its `View` (`O110-8`, `AckBeforeReclaim` forbidden).
                let new_seg_paths: BTreeSet<&str> =
                    segments.segments.iter().map(|s| s.path.as_str()).collect();
                for old_seg in &view.segments.segments {
                    if !new_seg_paths.contains(old_seg.path.as_str()) {
                        self.compacted_superseded.push(SupersededSegment {
                            era: old_era,
                            path: old_seg.path.clone(),
                            segment: Arc::downgrade(old_seg),
                        });
                    }
                }
                drop(installed);
                drop(view);

                self.group_rt.reinstall_erased_with_suffix(
                    &proven,
                    log_index,
                    segment_summaries,
                    carried_suffix,
                    cut,
                    segments,
                    new_era,
                );
                if cut > 0 {
                    let _ = self.replica.on_event(ReplicaEvent::CompactLog {
                        new_first_index: cut + 1,
                    });
                }
                self.voter_erasure.on_switched(new_era, cut);
                save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
                let residual = self.build_residual_report(leases)?;
                let held_files = residual.superseded().count();
                Ok(VoterEraseStepOutcome::Switched {
                    generation: new_era,
                    cut,
                    held_files: held_files + self.voter_erasure.staged_stale_dirs.len(),
                })
            }
        }
    }

    fn build_residual_report(
        &mut self,
        leases: &BTreeSet<String>,
    ) -> Result<ResidualReport, Fault> {
        let effective = self.effective_leases(leases);
        let mut files = self.meta.inventory(self.slot)?;
        for file in &mut files {
            if !file.live
                && effective
                    .iter()
                    .any(|held| *held == file.path || held.ends_with(&format!("/{}", file.path)))
            {
                file.held.push(HeldReason::Lease);
            }
        }
        Ok(ResidualReport {
            files,
            leased: effective.into_iter().collect(),
            unavailable: Vec::new(),
        })
    }

    /// Returns this voter's own-files erasure & residual report (`D43`: names only this voter's
    /// local files, never reads another voter's files).
    pub fn voter_residual_report(
        &mut self,
        leases: &BTreeSet<String>,
    ) -> Result<VoterErasureReport, Fault> {
        let residual = self.build_residual_report(leases)?;
        Ok(VoterErasureReport {
            voter: self.voter_erasure.voter,
            incarnation: self.voter_erasure.incarnation,
            file_generation: self.voter_erasure.file_generation,
            install_counter: self.voter_erasure.install_counter,
            local_deny_epoch: self.voter_erasure.local_deny_epoch,
            phase: self.voter_erasure.phase,
            held_reason: self.voter_erasure.held_reason.clone(),
            local_debt: self.voter_erasure.local_debt,
            staged_stale_dirs: self
                .voter_erasure
                .staged_stale_dirs
                .iter()
                .cloned()
                .collect(),
            residual,
        })
    }

    /// Captures a filtered snapshot pin at this voter's applied cut carrying `local_deny_epoch`
    /// (`O110-19`, `NoReintroductionAfterAck`).
    pub fn capture_filtered_snapshot_pin(
        &mut self,
        pins: SnapshotPinTracker,
        filter: Option<ErasePredicate>,
    ) -> Result<CapturedCut<X>, SnapshotBuildError> {
        let cut = self.group_rt.core().applied();
        let term = self.replica.term().max(1);
        let hs = self.group_rt.core().hard_state();
        let cs = self.replica.conf_state();
        let snap_cs = SnapshotConfState {
            voters: cs.voters,
            learners: cs.learners,
            voters_outgoing: cs.voters_outgoing,
            learners_next: cs.learners_next,
            auto_leave: cs.auto_leave,
        };
        self.meta.capture_snapshot_pin_filtered(
            cut,
            term,
            hs,
            snap_cs,
            pins,
            self.voter_erasure.local_deny_epoch,
            filter,
        )
    }

    /// Stages a stale/uncommitted incoming snapshot directory on this voter's own disk,
    /// immediately withdrawing any standing ack and marking local erasure debt (`O35-2`).
    pub fn stage_stale_snapshot_dir(
        &mut self,
        dir_suffix: &str,
        files: &[(&str, &[u8])],
    ) -> Result<Option<VoterErasureAck>, Fault> {
        let full = self.meta.stage_incoming_snapshot_dir(dir_suffix, files)?;
        let withdrawn = self.voter_erasure.on_staged_stale_snapshot(full);
        if withdrawn.is_some() {
            self.last_withdrawn_ack = withdrawn.clone();
        }
        save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)?;
        Ok(withdrawn)
    }

    /// Discards a staged incoming snapshot directory from this voter's own disk.
    pub fn discard_stale_snapshot_dir(&mut self, dir_name: &str) -> Result<(), Fault> {
        self.meta.discard_incoming_snapshot_dir(dir_name)?;
        self.voter_erasure.on_discard_staged_snapshot(dir_name);
        save_voter_erasure_state(&mut self.meta.disk_handle(), &self.voter_erasure)
    }

    /// Direct receipt lookup by key (for history verification after recovery).
    pub fn lookup_raw(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault> {
        self.meta.lookup(key)
    }

    /// Direct metric series key helper.
    pub fn metric_key(org: &Id, project: &Id, owner_key: &[u8], time_ns: i64) -> Vec<u8> {
        index_key(org, project, Signal::Metric, owner_key, time_ns)
    }

    fn schedule_release_rounds(&mut self, clock: Option<&dyn Clock>, out: &mut StepOutput) {
        let requests = self.group_rt.take_release_requests();
        for req in requests {
            if self.is_latched() {
                self.finish_release(req.token, req.term, req.applied, Err(Cause::Latched), out);
                continue;
            }
            if self.is_disk_hung() {
                self.finish_release(
                    req.token,
                    req.term,
                    req.applied,
                    Err(Cause::RetryableRefusal(Refusal::Overloaded)),
                    out,
                );
                continue;
            }
            if self.replica.role() != StateRole::Leader || self.replica.term() != req.term {
                self.finish_release(req.token, req.term, req.applied, Err(Cause::NoLeader), out);
                continue;
            }
            self.next_release_read_token = self.next_release_read_token.saturating_add(1);
            let read_token = self.next_release_read_token;
            self.pending_release_reads.insert(read_token, req);
            let actions = self
                .replica
                .on_event(ReplicaEvent::ReadIndex { token: read_token });
            self.process_replica_actions(actions, clock, out);
        }
    }

    fn finish_release(
        &mut self,
        token: u64,
        term: u64,
        applied: u64,
        result: Result<(), Cause>,
        out: &mut StepOutput,
    ) {
        let mut should_latch_domain = false;
        {
            let mut fx = StepDispatch {
                out,
                domain_latched: &mut should_latch_domain,
                crash: &self.crash,
            };
            self.group_rt
                .on_release_decision(&mut fx, token, term, applied, result);
        }
        if should_latch_domain {
            self.domain
                .disk()
                .latch_domain("replicated group failed closed during release");
        }
    }

    /// Releases any queued `CommitAdvanced` targets whose `hard_state.commit` is now durably
    /// certified in the WAL frontier, guaranteeing `meta_applied <= hard_state.commit <= last_index`
    /// at every crash/SIGKILL boundary.
    fn drain_durable_commits(&mut self, out: &mut StepOutput) {
        if self.group_rt.core().is_latched() {
            return;
        }
        let durable_commit = self.group_rt.core().hard_state().commit;
        let persisted = self.group_rt.core().persisted();
        while let Some(&(term, upto)) = self.pending_commit_advances.front() {
            if upto > durable_commit || upto > persisted {
                break;
            }
            self.pending_commit_advances.pop_front();
            let mut should_latch_domain = false;
            {
                let mut fx = StepDispatch {
                    out,
                    domain_latched: &mut should_latch_domain,
                    crash: &self.crash,
                };
                self.group_rt.on_commit_advanced(&mut fx, term, upto);
            }
            if should_latch_domain {
                self.domain
                    .disk()
                    .latch_domain("replicated group commit advance failed closed");
                break;
            }
        }
    }

    fn process_replica_actions(
        &mut self,
        initial: Vec<ReplicaAction>,
        clock: Option<&dyn Clock>,
        out: &mut StepOutput,
    ) {
        let mut queue = VecDeque::from(initial);
        while let Some(action) = queue.pop_front() {
            match action {
                ReplicaAction::Persist {
                    generation,
                    number,
                    snapshot,
                    entries,
                    hard_state,
                    must_sync: _,
                } => {
                    if let Some(snap) = snapshot {
                        self.pending_snapshot_ready = Some((generation, number, snap));
                        continue;
                    }
                    let truncate_from = entries.first().and_then(|first| {
                        (first.index <= self.queued_wal_last_index).then_some(first.index)
                    });
                    let mut repl_entries = Vec::with_capacity(entries.len());
                    let active_pred = self.voter_erasure.active_op.map(|op| op.predicate);
                    let mut delayed_match = false;
                    for e in entries {
                        let token = self.pending_proposal_tokens.remove(&(e.term, e.index));
                        let payload = if e.get_entry_type() == EntryType::EntryConfChangeV2 {
                            encode_conf_change_entry(&e.data)
                        } else {
                            e.data
                        };
                        if let Some(pred) = active_pred
                            && !is_raft_internal(&payload)
                            && decode_epoch_barrier(&payload).is_err()
                            && decode_recording_intent(&payload).is_err()
                            && decode_probe(&payload)
                                .map(|probe| probe.may_match(&pred).unwrap_or(true))
                                .unwrap_or(true)
                        {
                            delayed_match = true;
                        }
                        self.queued_wal_last_index = e.index;
                        repl_entries.push(ReplicatedEntry {
                            index: e.index,
                            term: e.term,
                            token,
                            payload,
                        });
                    }
                    if delayed_match {
                        if let Some(withdrawn) = self.voter_erasure.on_delayed_matching_wal_append()
                        {
                            self.last_withdrawn_ack = Some(withdrawn);
                        }
                        let _ = save_voter_erasure_state(
                            &mut self.meta.disk_handle(),
                            &self.voter_erasure,
                        );
                    }
                    let wal_hs = hard_state.as_ref().map(raft_to_wal_hs);
                    self.pending_wal_readies.push_back(number);
                    let mut should_latch_domain = false;
                    {
                        let mut fx = StepDispatch {
                            out,
                            domain_latched: &mut should_latch_domain,
                            crash: &self.crash,
                        };
                        self.group_rt.persist_replicated(
                            &mut fx,
                            number,
                            truncate_from,
                            repl_entries,
                            wal_hs,
                        );
                    }
                    if should_latch_domain {
                        self.domain
                            .disk()
                            .latch_domain("replicated group WAL append failed closed");
                    }
                    if self.group_rt.core().is_latched() {
                        if let Some(num) = self.pending_wal_readies.pop_front() {
                            self.pending_wal_readies.clear();
                            queue.extend(self.replica.on_event(ReplicaEvent::Persisted {
                                generation,
                                number: num,
                                result: Err(PersistError::Latched),
                            }));
                        }
                        continue;
                    }
                    // If `PersistReplicated` was a no-op ready with no pending WAL work, it certified immediately.
                    for ready_num in self.group_rt.take_certified_readies() {
                        while let Some(&front) = self.pending_wal_readies.front() {
                            if front <= ready_num {
                                self.pending_wal_readies.pop_front();
                            } else {
                                break;
                            }
                        }
                        queue.extend(self.replica.on_event(ReplicaEvent::Persisted {
                            generation,
                            number: ready_num,
                            result: Ok(()),
                        }));
                    }
                }
                ReplicaAction::Send { to, message } => {
                    out.events.push(GroupOutEvent::Send { to, message });
                }
                ReplicaAction::Apply {
                    generation: _,
                    entries,
                } => {
                    let Some(last) = entries.last() else {
                        continue;
                    };
                    self.pending_commit_advances
                        .push_back((last.term, last.index));
                    self.drain_durable_commits(out);
                }
                ReplicaAction::ReadReady { token, index, term } => {
                    if let Some(req) = self.pending_release_reads.remove(&token) {
                        out.events.push(GroupOutEvent::Point("release_ready"));
                        self.crash.hit("release_ready");
                        let ok = !self.is_latched()
                            && !self.is_disk_hung()
                            && self.replica.role() == StateRole::Leader
                            && self.replica.term() == req.term
                            && term == req.term
                            && index >= req.index
                            && self.group_rt.core().published() >= req.applied;
                        let decision = if ok {
                            Ok(())
                        } else if self.is_disk_hung() {
                            Err(Cause::RetryableRefusal(Refusal::Overloaded))
                        } else {
                            Err(Cause::NoLeader)
                        };
                        self.finish_release(req.token, req.term, req.applied, decision, out);
                    } else if self.is_disk_hung() {
                        let overloaded = Fault::at(
                            Stage::NotCommitted,
                            Cause::RetryableRefusal(Refusal::Overloaded),
                        );
                        if let Some(outcome) =
                            self.fence_coord
                                .on_read_failed(token, overloaded, &self.replica)
                        {
                            out.events.push(GroupOutEvent::Fence(outcome));
                        } else {
                            let (resolved, more) = self.read_coalescer.on_read_failed(
                                token,
                                overloaded,
                                &mut self.replica,
                            );
                            for (read_id, res) in resolved {
                                match res {
                                    Ok(fence) => {
                                        out.events
                                            .push(GroupOutEvent::ReadReady { read_id, fence });
                                    }
                                    Err(error) => {
                                        out.events
                                            .push(GroupOutEvent::ReadFailed { read_id, error });
                                    }
                                }
                            }
                            queue.extend(more);
                        }
                    } else if let Some(outcome) =
                        self.fence_coord
                            .on_read_ready(token, index, term, &self.replica)
                    {
                        out.events.push(GroupOutEvent::Fence(outcome));
                    } else {
                        let fallback = FixedMonoClock(self.last_mono);
                        let clk: &dyn Clock = clock.unwrap_or(&fallback);
                        let applied = self.group_rt.core().published();
                        let (resolved, more) = self.read_coalescer.on_read_ready(
                            token,
                            index,
                            term,
                            applied,
                            &mut self.replica,
                            clk,
                        );
                        for (read_id, res) in resolved {
                            match res {
                                Ok(fence) => {
                                    out.events.push(GroupOutEvent::ReadReady { read_id, fence });
                                }
                                Err(error) => {
                                    out.events
                                        .push(GroupOutEvent::ReadFailed { read_id, error });
                                }
                            }
                        }
                        queue.extend(more);
                    }
                }
                ReplicaAction::ReadFailed { token, fault } => {
                    if let Some(req) = self.pending_release_reads.remove(&token) {
                        let cause = if fault.latched() || self.is_latched() {
                            Cause::Latched
                        } else if self.is_disk_hung() {
                            Cause::RetryableRefusal(Refusal::Overloaded)
                        } else {
                            Cause::NoLeader
                        };
                        self.finish_release(req.token, req.term, req.applied, Err(cause), out);
                    } else if let Some(outcome) =
                        self.fence_coord.on_read_failed(token, fault, &self.replica)
                    {
                        out.events.push(GroupOutEvent::Fence(outcome));
                    } else {
                        let (resolved, more) =
                            self.read_coalescer
                                .on_read_failed(token, fault, &mut self.replica);
                        for (read_id, res) in resolved {
                            match res {
                                Ok(fence) => {
                                    out.events.push(GroupOutEvent::ReadReady { read_id, fence });
                                }
                                Err(error) => {
                                    out.events
                                        .push(GroupOutEvent::ReadFailed { read_id, error });
                                }
                            }
                        }
                        queue.extend(more);
                    }
                }
                ReplicaAction::Reply { token, outcome } => {
                    // `Outcome::Applied(CommittedPosition)` from `ReplicaCore` is NEVER directly
                    // released to the client — `GroupCore`'s async Safe ReadIndex release gate
                    // issues the terminal `Outcome::Applied(Receipt)` after view publish & checks.
                    if matches!(outcome, Outcome::Applied(_)) {
                        continue;
                    }
                    let mapped = match outcome {
                        Outcome::NotCommitted(f) => Outcome::NotCommitted(f),
                        Outcome::Ambiguous(f) => Outcome::Ambiguous(f),
                        Outcome::AppliedRejected(f) => Outcome::AppliedRejected(f),
                        Outcome::Applied(_) => unreachable!(),
                    };
                    // If `token` is waiting in `pending_release_reads` or `GroupCore`, resolve via release gate.
                    if let Some((&rtok, _)) = self
                        .pending_release_reads
                        .iter()
                        .find(|(_, req)| req.token == token)
                    {
                        if let Some(req) = self.pending_release_reads.remove(&rtok) {
                            let cause = if mapped.fault().is_some_and(|f| f.latched()) {
                                Cause::Latched
                            } else {
                                Cause::NoLeader
                            };
                            self.finish_release(req.token, req.term, req.applied, Err(cause), out);
                        }
                    } else {
                        self.group_rt.cancel_op(token);
                        self.pending_proposal_tokens.retain(|_, t| *t != token);
                        out.events.push(GroupOutEvent::Reply {
                            token,
                            outcome: mapped,
                        });
                    }
                }
                ReplicaAction::FetchEntries {
                    generation,
                    term,
                    low,
                    high,
                    max_size,
                    ctx,
                } => {
                    let mut fetched = Vec::new();
                    let mut total_bytes = 0u64;
                    let log_index = self.group_rt.core().wal_log_index();
                    for idx in low..high {
                        let Some(loc) = log_index.locator_of(idx) else {
                            break;
                        };
                        let Ok(payload) = self.source.frame(&loc) else {
                            break;
                        };
                        let entry = if let Some(raw_cc) = decode_conf_change_entry(&payload) {
                            Entry {
                                entry_type: EntryType::EntryConfChangeV2 as i32,
                                term: loc.term,
                                index: idx,
                                data: raw_cc.to_vec(),
                                context: Vec::new(),
                                sync_log: false,
                            }
                        } else {
                            Entry {
                                entry_type: EntryType::EntryNormal as i32,
                                term: loc.term,
                                index: idx,
                                data: payload,
                                context: Vec::new(),
                                sync_log: false,
                            }
                        };
                        let sz = entry.data.len() as u64 + 32;
                        if let Some(limit) = max_size
                            && !fetched.is_empty()
                            && total_bytes.saturating_add(sz) > limit
                        {
                            break;
                        }
                        total_bytes = total_bytes.saturating_add(sz);
                        fetched.push(entry);
                    }
                    queue.extend(self.replica.on_event(ReplicaEvent::EntriesFetched {
                        generation,
                        term,
                        ctx,
                        entries: fetched,
                    }));
                }
                ReplicaAction::FetchSnapshot { request_index, to } => {
                    out.events
                        .push(GroupOutEvent::FetchSnapshot { request_index, to });
                }
                ReplicaAction::LeaderChanged { leader, term } => {
                    // Fail any pending release reads whose term no longer matches or when no longer
                    // leader (even on rapid step-down + re-election into a higher term).
                    let is_leader = self.replica.role() == StateRole::Leader;
                    let cur_term = self.replica.term();
                    let stale_keys: Vec<u64> = self
                        .pending_release_reads
                        .iter()
                        .filter_map(|(&rtok, req)| {
                            (!is_leader || req.term != cur_term).then_some(rtok)
                        })
                        .collect();
                    for rtok in stale_keys {
                        if let Some(req) = self.pending_release_reads.remove(&rtok) {
                            self.finish_release(
                                req.token,
                                req.term,
                                req.applied,
                                Err(Cause::NoLeader),
                                out,
                            );
                        }
                    }
                    out.events
                        .push(GroupOutEvent::LeaderChanged { leader, term });
                }
                ReplicaAction::Latched { reason } => {
                    let mut should_latch_domain = false;
                    {
                        let mut fx = StepDispatch {
                            out,
                            domain_latched: &mut should_latch_domain,
                            crash: &self.crash,
                        };
                        self.group_rt.fail_closed(&mut fx);
                    }
                    if should_latch_domain {
                        self.domain
                            .disk()
                            .latch_domain("replicated group core latched");
                    }
                    self.pending_release_reads.clear();
                    out.events.push(GroupOutEvent::Latched { reason });
                }
            }
        }
    }
}

fn required_permission(signal: Signal) -> Permission {
    match signal {
        Signal::ProfileChunk => Permission::ProfilesRead,
        Signal::ReplayChunk => Permission::ReplayRead,
        _ => Permission::TelemetryRead,
    }
}

/// Shared read-authority abstraction uniting local `sp_auth::Scope` and cert-validated
/// [`ForwardedReadScope`] so both execute the exact same R-28 and PR-5 checks (`D7.2-7`).
trait ReadAuthority {
    fn org(&self) -> Id;
    fn policy_epoch(&self) -> u64;
    fn allows(&self, project: Id, perm: Permission) -> bool;
    fn may_read_row(&self, project: Id, signal: Signal, source_class: u8, source: Id) -> bool;
}

impl ReadAuthority for &Scope {
    fn org(&self) -> Id {
        Scope::org(self)
    }

    fn policy_epoch(&self) -> u64 {
        Scope::policy_epoch(self).get()
    }

    fn allows(&self, project: Id, perm: Permission) -> bool {
        Scope::allows(self, project, perm)
    }

    fn may_read_row(&self, project: Id, signal: Signal, source_class: u8, source: Id) -> bool {
        may_read_row(self, project, signal, source_class, source)
    }
}

impl ReadAuthority for &ForwardedReadScope {
    fn org(&self) -> Id {
        self.org
    }

    fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    fn allows(&self, project: Id, perm: Permission) -> bool {
        ForwardedReadScope::allows(self, project, perm)
    }

    fn may_read_row(&self, project: Id, signal: Signal, source_class: u8, source: Id) -> bool {
        if !ForwardedReadScope::allows(self, project, required_permission(signal)) {
            return false;
        }
        let restricted = !matches!(signal, Signal::ProfileChunk | Signal::ReplayChunk)
            && SourceClass::from_code(source_class) == Some(SourceClass::RestrictedRaw);
        !restricted || ForwardedReadScope::allows_restricted_source(self, project, source)
    }
}

/// R-28 row-level access check: signal permission plus `raw.read` & named source grant for
/// `SourceClass::RestrictedRaw` rows.
fn may_read_row(scope: &Scope, project: Id, signal: Signal, source_class: u8, source: Id) -> bool {
    if !scope.allows(project, required_permission(signal)) {
        return false;
    }
    let restricted = !matches!(signal, Signal::ProfileChunk | Signal::ReplayChunk)
        && SourceClass::from_code(source_class) == Some(SourceClass::RestrictedRaw);
    !restricted
        || SourceName::new(&source.to_string())
            .is_ok_and(|name| scope.allows_source(project, &name))
}

/// Whether `payload` is a Raft-internal entry (re-exported for engine diagnostics).
pub fn payload_is_raft_internal(payload: &[u8]) -> bool {
    is_raft_internal(payload)
}

// ------------------------------------------------------------------------------------------------
// Node-level replicated engine container: R-27 readiness, PR-10 hosting, and D7.2-6 fan-out scan
// ------------------------------------------------------------------------------------------------

/// Who initiated a fan-out scan (`D7.2-6`): rules NEVER receive partial results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanCaller {
    Interactive,
    Rule,
}

/// One shard that could not be scanned during a fan-out (`D7.2-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingGroup {
    pub slot: RouteSlot,
    pub group: Id,
    pub fault: Fault,
}

/// Per-shard watermark returned by a fan-out scan (`D7.2-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardWatermark {
    pub slot: RouteSlot,
    pub group: Id,
    pub read_index: u64,
    pub applied_index: u64,
    pub visible_last: Option<u64>,
}

/// One authorized row produced by a fenced shard or fan-out scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedRow {
    pub slot: RouteSlot,
    pub group: Id,
    pub index: u64,
    pub batch: Id,
    pub project: Id,
    pub time_ns: i64,
    pub record: Record,
}

/// Fan-out scan request across one or more data slots (`D7.2-6`).
#[derive(Clone, Debug)]
pub struct FanOutScanRequest {
    pub slots: Vec<RouteSlot>,
    pub caller: ScanCaller,
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub start_ns: i64,
    pub end_ns: i64,
    /// Interactive queries may opt into marked partial results; rules (`ScanCaller::Rule`) ALWAYS
    /// override this to `false` and never receive a partial result (`D7.2-6`).
    pub allow_partial: bool,
    pub min_cursors: BTreeMap<RouteSlot, u64>,
}

/// Result of a multi-group fan-out scan with per-shard watermarks and explicit partial marking (`D7.2-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FanOutScanResult {
    pub rows: Vec<ScannedRow>,
    pub watermarks: BTreeMap<RouteSlot, ShardWatermark>,
    pub partial: bool,
    pub missing: Vec<MissingGroup>,
}

/// Executes a multi-group fan-out scan across `request.slots` using `read_shard` to obtain a
/// quorum-fenced read of each shard (`D7.2-6`).
///
/// * If `request.caller == ScanCaller::Rule`, `allow_partial` is ALWAYS treated as `false`: any
///   missing, no-quorum, latched, or unreachable shard returns a typed `Err(fault)`.
/// * If `request.caller == ScanCaller::Interactive && !request.allow_partial`, any missing shard
///   returns a typed `Err(fault)`.
/// * If `request.caller == ScanCaller::Interactive && request.allow_partial`, missing shards are
///   recorded in [`FanOutScanResult::missing`] with `partial = true` — NEVER silently omitted.
pub fn fan_out_scan<F>(
    request: &FanOutScanRequest,
    mut read_shard: F,
) -> Result<FanOutScanResult, Fault>
where
    F: FnMut(RouteSlot, u64) -> Result<(Vec<ScannedRow>, ShardWatermark), Fault>,
{
    if request.slots.is_empty() || request.projects.is_empty() || request.start_ns > request.end_ns
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    // Rules ALWAYS set AllowPartial=false and NEVER receive a partial result (`D7.2-6`).
    let allow_partial = match request.caller {
        ScanCaller::Rule => false,
        ScanCaller::Interactive => request.allow_partial,
    };
    let mut rows = Vec::new();
    let mut watermarks = BTreeMap::new();
    let mut missing = Vec::new();
    for &slot in &request.slots {
        let min_cursor = request.min_cursors.get(&slot).copied().unwrap_or(0);
        match read_shard(slot, min_cursor) {
            Ok((mut shard_rows, wm)) => {
                rows.append(&mut shard_rows);
                watermarks.insert(slot, wm);
            }
            Err(fault) => {
                if !allow_partial {
                    return Err(fault);
                }
                missing.push(MissingGroup {
                    slot,
                    group: group_id(slot),
                    fault,
                });
            }
        }
    }
    rows.sort_by_key(|r| (r.time_ns, r.slot.get(), r.index));
    let partial = !missing.is_empty();
    Ok(FanOutScanResult {
        rows,
        watermarks,
        partial,
        missing,
    })
}

/// Multi-group replicated node hosting a subset (or all 64) of data slots plus shared PR-5
/// [`AuthorityCell`], enforcing R-27 / R-31 node readiness (`D7.1-16`, `D7.1-21`, `D7.1-29`) and
/// PR-10 non-voter refusal.
pub struct ReplicatedNode<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    node_id: u64,
    groups: BTreeMap<RouteSlot, ReplicatedGroup<X>>,
    hosted: HostedGroups,
    authority: Arc<AuthorityCell>,
    closing: bool,
    control_latched: bool,
    watchdog: DiskWatchdog,
    pending_watchdog_outputs: Vec<(RouteSlot, StepOutput)>,
    pressure: Option<PressureTracker>,
    last_pressure_refusal: Option<PressureRefusal>,
}

impl<X: DurableDisk + Send + 'static> ReplicatedNode<X>
where
    X::File: Send + Sync + 'static,
{
    pub fn new(node_id: u64, authority: Arc<AuthorityCell>) -> ReplicatedNode<X> {
        Self::with_watchdog(node_id, authority, WatchdogConfig::default())
    }

    /// Creates a replicated node with an explicit hung-disk watchdog configuration (`D7.1-16`, R-31).
    pub fn with_watchdog(
        node_id: u64,
        authority: Arc<AuthorityCell>,
        watchdog: WatchdogConfig,
    ) -> ReplicatedNode<X> {
        ReplicatedNode {
            node_id,
            groups: BTreeMap::new(),
            hosted: HostedGroups::new(),
            authority,
            closing: false,
            control_latched: false,
            watchdog: DiskWatchdog::new(watchdog),
            pending_watchdog_outputs: Vec::new(),
            pressure: None,
            last_pressure_refusal: None,
        }
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    pub fn authority(&self) -> &Arc<AuthorityCell> {
        &self.authority
    }

    pub fn hosted(&self) -> &HostedGroups {
        &self.hosted
    }

    /// Registers a hosted voter group on this node.
    pub fn insert_group(&mut self, group: ReplicatedGroup<X>) {
        let slot = group.slot();
        self.hosted.add_voter_slot(slot.get());
        self.hosted.add_voter_group(group.wal_group());
        self.groups.insert(slot, group);
    }

    pub fn group(&self, slot: RouteSlot) -> Option<&ReplicatedGroup<X>> {
        self.groups.get(&slot)
    }

    pub fn group_mut(&mut self, slot: RouteSlot) -> Option<&mut ReplicatedGroup<X>> {
        self.groups.get_mut(&slot)
    }

    pub fn begin_close(&mut self) {
        self.closing = true;
    }

    /// Records whether this node's control write domain (`"control"`) is permanently latched.
    pub fn set_control_latched(&mut self, latched: bool) {
        self.control_latched = latched;
    }

    /// Returns whether this node's control write domain is permanently latched.
    pub fn is_control_latched(&self) -> bool {
        self.control_latched
    }

    /// Updates the node's hung-disk watchdog configuration.
    pub fn set_watchdog_config(&mut self, config: WatchdogConfig) {
        self.watchdog.set_config(config);
    }

    /// Returns read-only access to this node's [`DiskWatchdog`].
    pub fn watchdog(&self) -> &DiskWatchdog {
        &self.watchdog
    }

    /// Begins tracking an in-flight disk operation on `domain` (a data slot or `"control"`) at
    /// monotonic timestamp `now_ns`.
    pub fn begin_disk_op(
        &mut self,
        domain: DomainName,
        kind: DiskOpKind,
        now_ns: u64,
    ) -> WatchdogOpId {
        self.watchdog.begin(domain, kind, now_ns)
    }

    /// Completes ONLY the matching `op_id` on this node's [`DiskWatchdog`], re-evaluates all
    /// remaining active ops at `now_ns`, synchronizes hung status into every hosted data group,
    /// and returns `(completed, outputs)` so no failure/latch events are ever silently discarded.
    pub fn complete_disk_op_steps(
        &mut self,
        op_id: WatchdogOpId,
        now_ns: u64,
    ) -> (bool, Vec<(RouteSlot, StepOutput)>) {
        let completed = self.watchdog.complete_at(op_id, now_ns);
        let status = self.watchdog.status();
        let outputs = self.sync_watchdog_to_groups(&status);
        (completed, outputs)
    }

    /// Completes ONLY the matching `op_id` on this node's [`DiskWatchdog`], refreshes watchdog
    /// status at `now_ns`, and synchronizes hung status into every hosted data group (buffering
    /// any emitted [`StepOutput`]s retrievable via [`Self::take_watchdog_outputs`]).
    pub fn complete_disk_op(&mut self, op_id: WatchdogOpId, now_ns: u64) -> bool {
        let (completed, outputs) = self.complete_disk_op_steps(op_id, now_ns);
        self.pending_watchdog_outputs.extend(outputs);
        completed
    }

    /// Polls this node's [`DiskWatchdog`] at monotonic timestamp `now_ns` (independent of any
    /// worker queue), updates hung status on every hosted data group without latching anything,
    /// and returns both the deterministic [`WatchdogStatus`] and any non-empty group [`StepOutput`]s
    /// emitted (such as retryable `ReadFailed` / `Reply` on transition into hung).
    pub fn poll_watchdog_steps(
        &mut self,
        now_ns: u64,
    ) -> (WatchdogStatus, Vec<(RouteSlot, StepOutput)>) {
        let status = self.watchdog.poll(now_ns);
        let outputs = self.sync_watchdog_to_groups(&status);
        (status, outputs)
    }

    /// Polls this node's [`DiskWatchdog`] at monotonic timestamp `now_ns` (independent of any
    /// worker queue), updates hung status on every hosted data group without latching anything,
    /// buffers any emitted [`StepOutput`]s (retrievable via [`Self::take_watchdog_outputs`]), and
    /// returns the deterministic [`WatchdogStatus`].
    pub fn poll_watchdog(&mut self, now_ns: u64) -> WatchdogStatus {
        let (status, outputs) = self.poll_watchdog_steps(now_ns);
        self.pending_watchdog_outputs.extend(outputs);
        status
    }

    /// Drains any [`StepOutput`]s buffered by [`Self::poll_watchdog`] or [`Self::complete_disk_op`].
    pub fn take_watchdog_outputs(&mut self) -> Vec<(RouteSlot, StepOutput)> {
        core::mem::take(&mut self.pending_watchdog_outputs)
    }

    fn sync_watchdog_to_groups(&mut self, status: &WatchdogStatus) -> Vec<(RouteSlot, StepOutput)> {
        let mut outputs = Vec::new();
        for (&slot, group) in &mut self.groups {
            let hung = status.is_domain_hung(&DomainName::slot(slot));
            let step = group.set_disk_hung(hung, None);
            if !step.io.is_empty() || !step.events.is_empty() {
                outputs.push((slot, step));
            }
        }
        outputs
    }

    /// Attaches a PR-11 [`PressureTracker`] to this replicated node (`D12-2`, `D12-15`, `D12-16`)
    /// and performs an initial sample immediately.
    pub fn attach_pressure_tracker(&mut self, mut tracker: PressureTracker) -> PressureStatus {
        let status = tracker.sample();
        self.pressure = Some(tracker);
        status
    }

    /// Immediately samples the attached disk-pressure meter and returns the updated typed status.
    pub fn sample_pressure(&mut self) -> Option<PressureStatus> {
        self.pressure.as_mut().map(PressureTracker::sample)
    }

    /// Returns the current typed disk-pressure status without polling the meter.
    pub fn pressure_status(&self) -> Option<PressureStatus> {
        self.pressure.as_ref().map(PressureTracker::status)
    }

    /// Returns the most recent typed disk-pressure refusal recorded by this node, if any (`D12-16`).
    pub fn last_pressure_refusal(&self) -> Option<PressureRefusal> {
        self.last_pressure_refusal
    }

    /// Evaluates whether a telemetry batch is admitted under the node's current PR-11 disk pressure.
    pub fn check_telemetry_admission(&mut self, batch: &NormalizedBatch) -> AdmissionDecision {
        match self.pressure.as_mut() {
            Some(tracker) => {
                let decision = tracker.evaluate_batch(batch);
                if let AdmissionDecision::Deny(refusal) = decision {
                    self.last_pressure_refusal = Some(refusal);
                }
                decision
            }
            None => AdmissionDecision::Allow {
                class: PressureClass::Normal,
                warning: false,
            },
        }
    }

    /// Evaluates reserved consensus / control / receipt traffic against remaining reserved capacity (`D12-15`).
    pub fn check_reserved_traffic(&mut self, required_bytes: u64) -> AdmissionDecision {
        match self.pressure.as_mut() {
            Some(tracker) => {
                let decision = tracker.evaluate_reserved(required_bytes);
                if let AdmissionDecision::Deny(refusal) = decision {
                    self.last_pressure_refusal = Some(refusal);
                }
                decision
            }
            None => AdmissionDecision::Allow {
                class: PressureClass::Normal,
                warning: false,
            },
        }
    }

    /// Proposes a telemetry batch to the hosted voter group for `slot`, enforcing PR-11 disk
    /// pressure before proposing to Raft or touching the WAL (`D12-2`, `D12-15`, `D12-16`).
    pub fn propose_batch(
        &mut self,
        slot: RouteSlot,
        token: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
        required_control_index: u64,
        clock: Option<&dyn Clock>,
    ) -> StepOutput {
        let mut out = StepOutput::default();
        if self.closing {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Closing),
            });
            return out;
        }
        if let AdmissionDecision::Deny(refusal) = self.check_telemetry_admission(batch) {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(refusal.to_cause()),
            });
            return out;
        }
        let Some(group) = self.groups.get_mut(&slot) else {
            out.events.push(GroupOutEvent::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Invalid(InvalidReason::Route)),
            });
            return out;
        };
        group.propose_batch(token, scope, batch, required_control_index, clock)
    }

    /// PR-10 check: returns typed non-retryable [`ReadError::UnsupportedSlot`] naming `slot` when
    /// this node hosts no voter for `slot`.
    pub fn check_slot_hosted(&self, slot: RouteSlot) -> Result<(), ReadError> {
        self.hosted.check_slot_hosted(slot.get())
    }

    /// Detailed typed node-level readiness aggregating all hosted data domains and `"control"` by
    /// canonical [`DomainName`] for the Phase 3 health surface (`D7.1-16`, `D7.1-29`, R-27, R-31).
    pub fn node_readiness(&self) -> NodeReadiness {
        let mut latched_domains: Vec<DomainName> = self
            .groups
            .iter()
            .filter(|&(_, g)| g.is_latched())
            .map(|(&slot, _)| DomainName::slot(slot))
            .collect();
        if self.control_latched {
            latched_domains.push(DomainName::control());
        }
        let mut watchdog = self.watchdog.status();
        // Also reflect any group whose `disk_hung` flag was toggled directly (even without going
        // through `ReplicatedNode::poll_watchdog`).
        for (&slot, g) in &self.groups {
            if g.is_disk_hung() {
                let name = DomainName::slot(slot);
                if !watchdog.hung_domains.contains(&name) {
                    watchdog.hung_domains.push(name);
                }
            }
        }
        let pressure_meter_failed = self
            .pressure
            .as_ref()
            .is_some_and(PressureTracker::is_meter_failed);
        NodeReadiness::compute(
            self.closing,
            latched_domains,
            watchdog,
            pressure_meter_failed,
        )
    }

    /// Node-level readiness (R-27 / R-31 / `D7.1-16` / `D7.1-21` / `D7.1-29` / PR-11): `Ready`,
    /// or `Unready` naming every latched or hung domain by [`DomainName`] (covering both data
    /// slots and `"control"`), or `Unready` with [`UnreadyReason::PressureMeterFailed`] /
    /// [`UnreadyReason::Closing`].
    pub fn readiness(&self) -> Readiness {
        self.node_readiness().summary
    }

    /// Voter-local fenced read of `slot` on this node, enforcing PR-10 (`UnsupportedSlot`) when
    /// this node hosts no voter of `slot`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_slot_fenced(
        &self,
        slot: RouteSlot,
        fenced_index: u64,
        scope: &Scope,
        projects: &[Id],
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
        now_wall_ns: u64,
    ) -> Result<(Vec<ScannedRow>, ShardWatermark), ReadError> {
        self.check_slot_hosted(slot)?;
        if self.closing {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Closing,
            )));
        }
        let Some(group) = self.groups.get(&slot) else {
            return Err(ReadError::unsupported_slot_error(slot.get()));
        };
        group
            .scan_fenced(
                fenced_index,
                scope,
                projects,
                signal,
                start_ns,
                end_ns,
                now_wall_ns,
            )
            .map_err(ReadError::Fault)
    }

    /// Handles an inbound peer-forwarded fenced read on a voter node (`D7.2-7`, R-41 PR-10).
    ///
    /// Strictly verifies the caller's transport mTLS certificate ([`AuthenticatedPeer`]) and
    /// [`AuthorityContext`] BEFORE touching any group or view. Refuses spoofed peer identity,
    /// foreign installation/org, stale incarnation, and stale policy epoch with typed faults.
    pub fn handle_forwarded_read(
        &self,
        peer: &AuthenticatedPeer,
        req: &ForwardedReadRequest,
        auth_ctx: &AuthorityContext,
    ) -> ForwardedReadResponse {
        if let Err(err) = validate_forwarded_read_caller(peer, req, auth_ctx) {
            return ForwardedReadResponse {
                call_id: req.call_id,
                slot: req.slot,
                responder_node: self.node_id,
                result: Err(err.to_fault()),
            };
        }
        if self.closing {
            return ForwardedReadResponse {
                call_id: req.call_id,
                slot: req.slot,
                responder_node: self.node_id,
                result: Err(Fault::at(Stage::NotCommitted, Cause::Closing)),
            };
        }
        if let Err(err) = self.check_slot_hosted(req.slot) {
            return ForwardedReadResponse {
                call_id: req.call_id,
                slot: req.slot,
                responder_node: self.node_id,
                result: Err(err.fault()),
            };
        }
        let Some(group) = self.groups.get(&req.slot) else {
            return ForwardedReadResponse {
                call_id: req.call_id,
                slot: req.slot,
                responder_node: self.node_id,
                result: Err(ReadError::unsupported_slot_error(req.slot.get()).fault()),
            };
        };
        let result = group.scan_fenced_forwarded(
            req.fenced_index,
            &req.scope,
            &req.projects,
            req.signal,
            req.start_ns,
            req.end_ns,
            req.now_wall_ns,
        );
        ForwardedReadResponse {
            call_id: req.call_id,
            slot: req.slot,
            responder_node: self.node_id,
            result,
        }
    }

    /// Reads `slot` locally when this node hosts an active voter for `slot`, OR forwards the
    /// fenced read to a voter peer through `forward` with a peer-bound [`ForwardedReadScope`]
    /// (`D7.2-7`, R-41 PR-10).
    ///
    /// When `forward` is `None` and this node hosts no voter for `slot`, preserves the Phase 2
    /// PR-10 non-retryable [`ReadError::UnsupportedSlot`] refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_slot_or_forward(
        &self,
        slot: RouteSlot,
        fenced_index: u64,
        scope: &Scope,
        projects: &[Id],
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
        now_wall_ns: u64,
        forward: Option<(&mut dyn ForwardedReadExecutor, ForwardedReadMeta)>,
    ) -> Result<(Vec<ScannedRow>, ShardWatermark), ReadError> {
        if self.hosted.hosts_voter_for_slot(slot.get()) {
            return self.scan_slot_fenced(
                slot,
                fenced_index,
                scope,
                projects,
                signal,
                start_ns,
                end_ns,
                now_wall_ns,
            );
        }
        if self.closing {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Closing,
            )));
        }
        if projects.is_empty() || start_ns > end_ns {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Invalid(InvalidReason::Batch),
            )));
        }
        let Some((executor, meta)) = forward else {
            return Err(ReadError::unsupported_slot_error(slot.get()));
        };
        let fwd_scope = ForwardedReadScope::from_scope(
            scope,
            projects,
            signal,
            &meta.restricted_sources,
            meta.installation,
            meta.caller_role,
        );
        let req = ForwardedReadRequest {
            call_id: meta.call_id,
            slot,
            fenced_index,
            scope: fwd_scope,
            projects: projects.to_vec(),
            signal,
            start_ns,
            end_ns,
            now_wall_ns,
        };
        let resp = executor.forward_read(req).map_err(ReadError::Fault)?;
        if resp.call_id != meta.call_id
            || resp.slot != slot
            || resp.responder_node == 0
            || resp.responder_node == self.node_id
        {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Corrupt,
            )));
        }
        let (rows, wm) = resp.result.map_err(ReadError::Fault)?;
        if wm.slot != slot || wm.applied_index < fenced_index || rows.iter().any(|r| r.slot != slot)
        {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Corrupt,
            )));
        }
        Ok((rows, wm))
    }

    /// Returns the cursors of all hosted groups (diagnostic helper).
    pub fn applied_cursors(&self) -> BTreeMap<RouteSlot, Cursor> {
        self.groups
            .iter()
            .map(|(&slot, g)| {
                (
                    slot,
                    Cursor {
                        group: g.group(),
                        index: g.published_index(),
                    },
                )
            })
            .collect()
    }

    /// Iterates over all hosted `(slot, group)` entries.
    pub fn slots(&self) -> impl Iterator<Item = (RouteSlot, &ReplicatedGroup<X>)> {
        self.groups.iter().map(|(&s, g)| (s, g))
    }

    /// Mutably iterates over all hosted `(slot, group)` entries.
    pub fn slots_mut(&mut self) -> impl Iterator<Item = (RouteSlot, &mut ReplicatedGroup<X>)> {
        self.groups.iter_mut().map(|(&s, g)| (s, g))
    }

    /// Opens a real pull-only `sp_storage::live::Feed` subscribed to the hosted groups' live
    /// [`ViewCell`]s (`C05-10`, `C06-3`).
    #[allow(clippy::too_many_arguments)]
    pub fn subscribe(
        &self,
        clock: Arc<dyn Clock + Send + Sync>,
        closing: Arc<std::sync::atomic::AtomicBool>,
        limits: sp_storage::scan::ReadLimits,
        live_slots: &Arc<sp_storage::slots::SlotPool>,
        ctx: &Ctx,
        scope: &Scope,
        request: sp_storage::live::SubscribeRequest,
    ) -> Result<sp_storage::live::Feed, Fault> {
        if self.closing {
            return Err(Fault::from(Cause::Closing));
        }
        let sources: Vec<sp_storage::live::ViewSubscribeSource> = self
            .groups
            .values()
            .map(|g| sp_storage::live::ViewSubscribeSource {
                group: g.group(),
                cell: g.cell().clone(),
                source: g.source().clone(),
                deny: g.deny().clone(),
            })
            .collect();
        sp_storage::live::subscribe_views(
            sources, clock, closing, limits, live_slots, ctx, scope, request,
        )
    }
}
