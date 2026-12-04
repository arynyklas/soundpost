//! Version 2 TLA+ schedule parser and deterministic cluster replay (Task 2.10).
//!
//! Covers all five Phase 2 models (`models/README.md`):
//!
//! * [`ScheduleModel::Replica`] (`models/replica/ThreeVoter.tla`)
//! * [`ScheduleModel::Snapshot`] (`models/replica/SnapshotInstall.tla`)
//! * [`ScheduleModel::Membership`] (`models/replica/Membership.tla`)
//! * [`ScheduleModel::Composed`] (`models/composed/TwoSlotControl.tla`)
//! * [`ScheduleModel::Erasure`] (`models/erasure/ErasureVoters.tla`)
//!
//! `sp-sim` is a core crate scanned by `cargo xtask lint-seams`: this module parses from `&str` and performs no file
//! I/O. Every replay counts applied and skipped events ([`ReplayReport`]) so tests can assert the fixture's boundary
//! rather than passing vacuously when key events were skipped.

use core::fmt::{self, Debug};
use std::collections::BTreeMap;

use crate::cluster::Cluster;
use crate::disk::CrashPolicy;

/// Error returned when a Version 2 schedule JSON document is malformed or violates the schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleError {
    pub message: String,
}

impl ScheduleError {
    fn new(message: impl Into<String>) -> ScheduleError {
        ScheduleError {
            message: message.into(),
        }
    }
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ScheduleError {}

/// A parsed JSON value used for schedule constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

/// Which Phase 2 TLA+ model a Version 2 schedule belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduleModel {
    Replica,
    Snapshot,
    Membership,
    Composed,
    Erasure,
}

impl ScheduleModel {
    pub fn from_model_path(path: &str) -> Result<ScheduleModel, ScheduleError> {
        match path {
            "models/replica/ThreeVoter.tla" => Ok(ScheduleModel::Replica),
            "models/replica/SnapshotInstall.tla" => Ok(ScheduleModel::Snapshot),
            "models/replica/Membership.tla" => Ok(ScheduleModel::Membership),
            "models/composed/TwoSlotControl.tla" => Ok(ScheduleModel::Composed),
            "models/erasure/ErasureVoters.tla" => Ok(ScheduleModel::Erasure),
            other => Err(ScheduleError::new(format!(
                "unknown Version 2 schedule model `{other}`"
            ))),
        }
    }

    pub const fn model_path(self) -> &'static str {
        match self {
            ScheduleModel::Replica => "models/replica/ThreeVoter.tla",
            ScheduleModel::Snapshot => "models/replica/SnapshotInstall.tla",
            ScheduleModel::Membership => "models/replica/Membership.tla",
            ScheduleModel::Composed => "models/composed/TwoSlotControl.tla",
            ScheduleModel::Erasure => "models/erasure/ErasureVoters.tla",
        }
    }
}

/// Whether a schedule fixture is a mutant counterexample (`violates`) or a reachability witness (`reaches`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleClaim {
    Violates(String),
    Reaches(String),
}

/// Whether a dirty sector kept its synced or unsynced version across a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptState {
    Synced,
    Unsynced,
}

/// Sector reference inside a `crash` event's `survive` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectorRef {
    pub file: String,
    pub n: u64,
}

/// One survival decision of a `crash` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurviveEntry {
    pub kept: KeptState,
    pub sector: SectorRef,
}

impl SurviveEntry {
    /// Summarizes a `survive` list into a [`CrashPolicy`] (`Lose` if none unsynced, `Keep` if all unsynced, `Subset`
    /// if mixed).
    pub fn crash_policy(entries: &[SurviveEntry]) -> CrashPolicy {
        if entries.is_empty() {
            return CrashPolicy::Lose;
        }
        let any_synced = entries.iter().any(|e| e.kept == KeptState::Synced);
        let any_unsynced = entries.iter().any(|e| e.kept == KeptState::Unsynced);
        match (any_synced, any_unsynced) {
            (false, true) => CrashPolicy::Keep,
            (true, false) => CrashPolicy::Lose,
            _ => CrashPolicy::Subset,
        }
    }
}

/// Exogenous events of `models/replica/ThreeVoter.tla` (`schedules/replica/*.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplicaEvent {
    Propose {
        batch: String,
        node: String,
    },
    Tick {
        node: String,
    },
    Deliver {
        from: String,
        kind: String,
        term: u64,
        to: String,
    },
    Drop {
        from: String,
        kind: String,
        term: u64,
        to: String,
    },
    Duplicate {
        from: String,
        kind: String,
        term: u64,
        to: String,
    },
    PersistDone {
        node: String,
        ok: bool,
    },
    ApplyDone {
        cut: u64,
        node: String,
    },
    Crash {
        node: String,
        survive: Vec<SurviveEntry>,
    },
    Restart {
        node: String,
    },
    Partition {
        node: String,
    },
    Heal {
        node: String,
    },
    Read {
        node: String,
    },
}

/// Exogenous events of `models/replica/SnapshotInstall.tla` (`schedules/snapshot/*.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotEvent {
    CommitEntry {
        idx: u64,
        term: u64,
    },
    LeaderCut {
        cut: u64,
        retain_tail: bool,
    },
    LeaderTerm {
        term: u64,
    },
    DeliverChunk {
        chunk: u64,
        cut: u64,
        group: String,
        id: u64,
        term: u64,
    },
    DropChunk {
        chunk: u64,
        id: u64,
    },
    DuplicateChunk {
        chunk: u64,
        id: u64,
    },
    InjectStale {
        kind: String,
    },
    DeliverAppend {
        idx: u64,
        term: u64,
    },
    DeliverAck {
        cut: u64,
        id: u64,
        inc: u64,
    },
    StageFilesSync {
        generation: u64,
        ok: bool,
    },
    StageDirsSync {
        generation: u64,
        ok: bool,
    },
    RootDirSync {
        generation: u64,
        ok: bool,
    },
    Crash {
        node: String,
        survive: Vec<SurviveEntry>,
    },
    Restart {
        node: String,
    },
    WipeDisk {
        node: String,
    },
    Rejoin {
        inc: u64,
        node: String,
    },
}

/// Exogenous events of `models/replica/Membership.tla` (`schedules/membership/*.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembershipEvent {
    AddLearner {
        inc: u64,
        node: String,
        raft_id: u64,
        replace: u64,
    },
    BadFormat {
        raft_id: u64,
    },
    Elect {
        leader: u64,
        term: u64,
    },
    Handshake {
        format: String,
        raft_id: u64,
    },
    InstallSnapshot {
        cut: u64,
        raft_id: u64,
    },
    LagVoter {
        raft_id: u64,
    },
    LocalLayout {
        node: String,
        rev: u64,
    },
    ProposeData {
        term: u64,
    },
    ProposeJoint {
        new_id: u64,
        old_id: u64,
    },
    ProposeLeave {
        term: u64,
    },
    ProposeRemove {
        old_id: u64,
    },
    Replicate {
        idx: u64,
        raft_id: u64,
    },
    StepDown {
        leader: u64,
        term: u64,
    },
    WipeVoter {
        raft_id: u64,
    },
}

/// Exogenous events of `models/composed/TwoSlotControl.tla` (`schedules/composed/*.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposedEvent {
    BeginSaga {
        epoch: u64,
        kind: String,
    },
    CommitBarrier {
        epoch: u64,
        slot: String,
    },
    DeliverEffect {
        idx: u64,
        res: String,
        slot: String,
    },
    DeliverFence {
        res: String,
        slot: String,
    },
    DeliverProposal {
        res: String,
        slot: String,
    },
    DropCall {
        kind: String,
        res: String,
    },
    JoinReady {
        slot: String,
    },
    JoinStart {
        mode: String,
        slot: String,
    },
    ProposeBatch {
        res: String,
        slot: String,
    },
    ReadEvidence {
        res: String,
        slot: String,
        source: String,
    },
    Reserve {
        epoch: u64,
        res: String,
        slot: String,
    },
    RouterCrash,
    RouterRestart,
    SlotApply {
        idx: u64,
        slot: String,
    },
    SlotDown {
        slot: String,
    },
    SlotHeal {
        slot: String,
    },
    SlotSnapshot {
        cut: u64,
        slot: String,
    },
    StartCancel {
        res: String,
    },
    Timeout {
        res: String,
    },
}

/// Exogenous events of `models/erasure/ErasureVoters.tla` (`schedules/erasure/*.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErasureEvent {
    AppendEntry {
        idx: u64,
        kind: String,
        mode: String,
    },
    Apply {
        idx: u64,
        voter: String,
    },
    BuildSnap {
        cut: u64,
        deny_epoch: u64,
        id: u64,
        voter: String,
    },
    CloseReader {
        voter: String,
    },
    ConfirmDiskGone {
        inc: u64,
        voter: String,
    },
    CtrlInstallSnap,
    CtrlScrubGen {
        generation: u64,
    },
    DiscardStaleSnap {
        voter: String,
    },
    HoldErase {
        voter: String,
    },
    InstallSnap {
        cut: u64,
        id: u64,
        voter: String,
    },
    IssueReceipt {
        read_point: u64,
    },
    OpenReader {
        voter: String,
    },
    Reclaim {
        generation: u64,
        voter: String,
    },
    RefuseSnap {
        id: u64,
        voter: String,
    },
    ReplaceDisk {
        new_inc: u64,
        old_inc: u64,
        voter: String,
    },
    Replicate {
        idx: u64,
        voter: String,
    },
    StageStaleSnap {
        id: u64,
        voter: String,
    },
    SwitchGen {
        cut: u64,
        generation: u64,
        voter: String,
    },
    VoterAck {
        cut: u64,
        generation: u64,
        inc: u64,
        voter: String,
    },
    VoterDown {
        voter: String,
    },
    VoterUp {
        voter: String,
    },
}

/// One typed exogenous event of a Version 2 schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleEvent {
    Replica(ReplicaEvent),
    Snapshot(SnapshotEvent),
    Membership(MembershipEvent),
    Composed(ComposedEvent),
    Erasure(ErasureEvent),
}

impl ScheduleEvent {
    /// The JSON `"ev"` tag name of this event.
    pub const fn ev_name(&self) -> &'static str {
        match self {
            ScheduleEvent::Replica(e) => match e {
                ReplicaEvent::Propose { .. } => "propose",
                ReplicaEvent::Tick { .. } => "tick",
                ReplicaEvent::Deliver { .. } => "deliver",
                ReplicaEvent::Drop { .. } => "drop",
                ReplicaEvent::Duplicate { .. } => "duplicate",
                ReplicaEvent::PersistDone { .. } => "persist_done",
                ReplicaEvent::ApplyDone { .. } => "apply_done",
                ReplicaEvent::Crash { .. } => "crash",
                ReplicaEvent::Restart { .. } => "restart",
                ReplicaEvent::Partition { .. } => "partition",
                ReplicaEvent::Heal { .. } => "heal",
                ReplicaEvent::Read { .. } => "read",
            },
            ScheduleEvent::Snapshot(e) => match e {
                SnapshotEvent::CommitEntry { .. } => "commit_entry",
                SnapshotEvent::LeaderCut { .. } => "leader_cut",
                SnapshotEvent::LeaderTerm { .. } => "leader_term",
                SnapshotEvent::DeliverChunk { .. } => "deliver_chunk",
                SnapshotEvent::DropChunk { .. } => "drop_chunk",
                SnapshotEvent::DuplicateChunk { .. } => "duplicate_chunk",
                SnapshotEvent::InjectStale { .. } => "inject_stale",
                SnapshotEvent::DeliverAppend { .. } => "deliver_append",
                SnapshotEvent::DeliverAck { .. } => "deliver_ack",
                SnapshotEvent::StageFilesSync { .. } => "stage_files_sync",
                SnapshotEvent::StageDirsSync { .. } => "stage_dirs_sync",
                SnapshotEvent::RootDirSync { .. } => "root_dir_sync",
                SnapshotEvent::Crash { .. } => "crash",
                SnapshotEvent::Restart { .. } => "restart",
                SnapshotEvent::WipeDisk { .. } => "wipe_disk",
                SnapshotEvent::Rejoin { .. } => "rejoin",
            },
            ScheduleEvent::Membership(e) => match e {
                MembershipEvent::AddLearner { .. } => "add_learner",
                MembershipEvent::BadFormat { .. } => "bad_format",
                MembershipEvent::Elect { .. } => "elect",
                MembershipEvent::Handshake { .. } => "handshake",
                MembershipEvent::InstallSnapshot { .. } => "install_snapshot",
                MembershipEvent::LagVoter { .. } => "lag_voter",
                MembershipEvent::LocalLayout { .. } => "local_layout",
                MembershipEvent::ProposeData { .. } => "propose_data",
                MembershipEvent::ProposeJoint { .. } => "propose_joint",
                MembershipEvent::ProposeLeave { .. } => "propose_leave",
                MembershipEvent::ProposeRemove { .. } => "propose_remove",
                MembershipEvent::Replicate { .. } => "replicate",
                MembershipEvent::StepDown { .. } => "step_down",
                MembershipEvent::WipeVoter { .. } => "wipe_voter",
            },
            ScheduleEvent::Composed(e) => match e {
                ComposedEvent::BeginSaga { .. } => "begin_saga",
                ComposedEvent::CommitBarrier { .. } => "commit_barrier",
                ComposedEvent::DeliverEffect { .. } => "deliver_effect",
                ComposedEvent::DeliverFence { .. } => "deliver_fence",
                ComposedEvent::DeliverProposal { .. } => "deliver_proposal",
                ComposedEvent::DropCall { .. } => "drop_call",
                ComposedEvent::JoinReady { .. } => "join_ready",
                ComposedEvent::JoinStart { .. } => "join_start",
                ComposedEvent::ProposeBatch { .. } => "propose_batch",
                ComposedEvent::ReadEvidence { .. } => "read_evidence",
                ComposedEvent::Reserve { .. } => "reserve",
                ComposedEvent::RouterCrash => "router_crash",
                ComposedEvent::RouterRestart => "router_restart",
                ComposedEvent::SlotApply { .. } => "slot_apply",
                ComposedEvent::SlotDown { .. } => "slot_down",
                ComposedEvent::SlotHeal { .. } => "slot_heal",
                ComposedEvent::SlotSnapshot { .. } => "slot_snapshot",
                ComposedEvent::StartCancel { .. } => "start_cancel",
                ComposedEvent::Timeout { .. } => "timeout",
            },
            ScheduleEvent::Erasure(e) => match e {
                ErasureEvent::AppendEntry { .. } => "append_entry",
                ErasureEvent::Apply { .. } => "apply",
                ErasureEvent::BuildSnap { .. } => "build_snap",
                ErasureEvent::CloseReader { .. } => "close_reader",
                ErasureEvent::ConfirmDiskGone { .. } => "confirm_disk_gone",
                ErasureEvent::CtrlInstallSnap => "ctrl_install_snap",
                ErasureEvent::CtrlScrubGen { .. } => "ctrl_scrub_gen",
                ErasureEvent::DiscardStaleSnap { .. } => "discard_stale_snap",
                ErasureEvent::HoldErase { .. } => "hold_erase",
                ErasureEvent::InstallSnap { .. } => "install_snap",
                ErasureEvent::IssueReceipt { .. } => "issue_receipt",
                ErasureEvent::OpenReader { .. } => "open_reader",
                ErasureEvent::Reclaim { .. } => "reclaim",
                ErasureEvent::RefuseSnap { .. } => "refuse_snap",
                ErasureEvent::ReplaceDisk { .. } => "replace_disk",
                ErasureEvent::Replicate { .. } => "replicate",
                ErasureEvent::StageStaleSnap { .. } => "stage_stale_snap",
                ErasureEvent::SwitchGen { .. } => "switch_gen",
                ErasureEvent::VoterAck { .. } => "voter_ack",
                ErasureEvent::VoterDown { .. } => "voter_down",
                ErasureEvent::VoterUp { .. } => "voter_up",
            },
        }
    }
}

/// Whether a driver applied or skipped a schedule event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventOutcome {
    Applied,
    Skipped,
}

/// Outcome summary of replaying a [`Schedule`]. Every replay test inspects `skipped` so that a fixture whose key
/// events were skipped fails instead of passing vacuously.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayReport {
    pub total: usize,
    pub applied: usize,
    pub skipped: usize,
    pub skipped_indices: Vec<usize>,
}

/// Drives exogenous [`ScheduleEvent`]s onto a [`Cluster`] and the core(s) under test.
pub trait ScheduleDriver<R> {
    fn apply(
        &mut self,
        cluster: &mut Cluster<R>,
        index: usize,
        event: &ScheduleEvent,
    ) -> Result<EventOutcome, String>;
}

impl<R, F> ScheduleDriver<R> for F
where
    F: FnMut(&mut Cluster<R>, usize, &ScheduleEvent) -> Result<EventOutcome, String>,
{
    fn apply(
        &mut self,
        cluster: &mut Cluster<R>,
        index: usize,
        event: &ScheduleEvent,
    ) -> Result<EventOutcome, String> {
        self(cluster, index, event)
    }
}

/// A parsed Version 2 model schedule ready for deterministic replay on a [`Cluster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub version: u32,
    pub name: String,
    pub model: ScheduleModel,
    pub config: String,
    pub claim: ScheduleClaim,
    pub constants: BTreeMap<String, JsonValue>,
    pub events: Vec<ScheduleEvent>,
}

impl Schedule {
    /// Parses and strictly validates a Version 2 schedule JSON document.
    pub fn parse(json: &str) -> Result<Schedule, ScheduleError> {
        let root = parse_json(json)?;
        let mut obj = into_object(root, "schedule root")?;

        let version = take_u64(&mut obj, "version", "schedule")?;
        if version != 2 {
            return Err(ScheduleError::new(format!(
                "expected schedule version 2, got {version}"
            )));
        }
        let name = take_nonempty_string(&mut obj, "name", "schedule")?;
        let model_path = take_nonempty_string(&mut obj, "model", "schedule")?;
        let model = ScheduleModel::from_model_path(&model_path)?;
        let config = take_nonempty_string(&mut obj, "config", "schedule")?;
        if name != config {
            return Err(ScheduleError::new(format!(
                "schedule `name` (`{name}`) and `config` (`{config}`) must agree"
            )));
        }

        let violates = obj.remove("violates");
        let reaches = obj.remove("reaches");
        let claim = match (violates, reaches) {
            (Some(v), None) => ScheduleClaim::Violates(into_nonempty_string(v, "violates")?),
            (None, Some(r)) => ScheduleClaim::Reaches(into_nonempty_string(r, "reaches")?),
            (Some(_), Some(_)) => {
                return Err(ScheduleError::new(
                    "schedule cannot specify both `violates` and `reaches`",
                ));
            }
            (None, None) => {
                return Err(ScheduleError::new(
                    "schedule must specify either `violates` or `reaches`",
                ));
            }
        };

        let constants = into_object(
            obj.remove("constants")
                .ok_or_else(|| ScheduleError::new("schedule missing `constants`"))?,
            "constants",
        )?;

        let raw_events = into_array(
            obj.remove("events")
                .ok_or_else(|| ScheduleError::new("schedule missing `events`"))?,
            "events",
        )?;
        if raw_events.is_empty() {
            return Err(ScheduleError::new("schedule `events` must not be empty"));
        }

        ensure_no_extra_keys(&obj, "schedule")?;

        let mut events = Vec::with_capacity(raw_events.len());
        for (idx, raw) in raw_events.into_iter().enumerate() {
            events.push(parse_event(model, idx, raw)?);
        }

        Ok(Schedule {
            version: 2,
            name,
            model,
            config,
            claim,
            constants,
            events,
        })
    }

    /// Replays every event of this schedule in order against `cluster` using `driver`, recording each step in the
    /// cluster trace and counting applied and skipped events.
    pub fn replay<R, D>(
        &self,
        cluster: &mut Cluster<R>,
        driver: &mut D,
    ) -> Result<ReplayReport, String>
    where
        R: Debug,
        D: ScheduleDriver<R>,
    {
        cluster.trace().event(
            "schedule",
            format_args!(
                "start name={} model={} events={}",
                self.name,
                self.model.model_path(),
                self.events.len()
            ),
        );
        let mut report = ReplayReport {
            total: self.events.len(),
            applied: 0,
            skipped: 0,
            skipped_indices: Vec::new(),
        };
        for (idx, event) in self.events.iter().enumerate() {
            let outcome = driver.apply(cluster, idx, event)?;
            let label = match outcome {
                EventOutcome::Applied => {
                    report.applied += 1;
                    "applied"
                }
                EventOutcome::Skipped => {
                    report.skipped += 1;
                    report.skipped_indices.push(idx);
                    "skipped"
                }
            };
            cluster.trace().event(
                "schedule",
                format_args!("step={idx} ev={} outcome={label}", event.ev_name()),
            );
        }
        cluster.trace().event(
            "schedule",
            format_args!(
                "done name={} total={} applied={} skipped={}",
                self.name, report.total, report.applied, report.skipped
            ),
        );
        Ok(report)
    }
}

// ------------------------------------------------------------------------------------------------
// Event schema parsing
// ------------------------------------------------------------------------------------------------

fn parse_event(
    model: ScheduleModel,
    idx: usize,
    raw: JsonValue,
) -> Result<ScheduleEvent, ScheduleError> {
    let ctx = format!("events[{idx}]");
    let mut obj = into_object(raw, &ctx)?;
    let ev = take_string(&mut obj, "ev", &ctx)?;
    let ctx = format!("events[{idx}] ({ev})");
    let parsed = match model {
        ScheduleModel::Replica => ScheduleEvent::Replica(parse_replica_event(&ev, &mut obj, &ctx)?),
        ScheduleModel::Snapshot => {
            ScheduleEvent::Snapshot(parse_snapshot_event(&ev, &mut obj, &ctx)?)
        }
        ScheduleModel::Membership => {
            ScheduleEvent::Membership(parse_membership_event(&ev, &mut obj, &ctx)?)
        }
        ScheduleModel::Composed => {
            ScheduleEvent::Composed(parse_composed_event(&ev, &mut obj, &ctx)?)
        }
        ScheduleModel::Erasure => ScheduleEvent::Erasure(parse_erasure_event(&ev, &mut obj, &ctx)?),
    };
    ensure_no_extra_keys(&obj, &ctx)?;
    Ok(parsed)
}

fn parse_survive(
    obj: &mut BTreeMap<String, JsonValue>,
    allowed_files: &[&str],
    ctx: &str,
) -> Result<Vec<SurviveEntry>, ScheduleError> {
    let val = obj
        .remove("survive")
        .ok_or_else(|| ScheduleError::new(format!("{ctx}: missing field `survive`")))?;
    let arr = into_array(val, &format!("{ctx}.survive"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.into_iter().enumerate() {
        let ictx = format!("{ctx}.survive[{i}]");
        let mut entry = into_object(item, &ictx)?;
        let kept_str = take_string(&mut entry, "kept", &ictx)?;
        let kept = match kept_str.as_str() {
            "synced" => KeptState::Synced,
            "unsynced" => KeptState::Unsynced,
            other => {
                return Err(ScheduleError::new(format!(
                    "{ictx}.kept: expected `synced` or `unsynced`, got `{other}`"
                )));
            }
        };
        let sector_val = entry
            .remove("sector")
            .ok_or_else(|| ScheduleError::new(format!("{ictx}: missing field `sector`")))?;
        let sctx = format!("{ictx}.sector");
        let mut sector_obj = into_object(sector_val, &sctx)?;
        let file = take_enum(&mut sector_obj, "file", allowed_files, &sctx)?;
        let n = take_u64(&mut sector_obj, "n", &sctx)?;
        ensure_no_extra_keys(&sector_obj, &sctx)?;
        ensure_no_extra_keys(&entry, &ictx)?;
        out.push(SurviveEntry {
            kept,
            sector: SectorRef { file, n },
        });
    }
    Ok(out)
}

const REPLICA_MSG_KINDS: [&str; 6] = [
    "VoteReq",
    "VoteResp",
    "AppendReq",
    "AppendResp",
    "HbReq",
    "HbResp",
];
const REPLICA_SURVIVE_FILES: [&str; 2] = ["wal", "hard_state"];
const SNAPSHOT_SURVIVE_FILES: [&str; 3] = ["current", "staged", "live_gen"];
const SNAPSHOT_STALE_KINDS: [&str; 3] = ["foreign_group", "stale_term", "missing_local_id"];
const MEMBERSHIP_FORMATS: [&str; 2] = ["v1", "old"];
const COMPOSED_SAGA_KINDS: [&str; 2] = ["deletion", "source_policy_change"];
const COMPOSED_CALL_KINDS: [&str; 3] = ["proposal", "fence", "evidence"];
const COMPOSED_JOIN_MODES: [&str; 2] = ["log", "snapshot"];
const COMPOSED_EVIDENCE_SOURCES: [&str; 4] = ["linearizable", "applied", "follower", "pre_fence"];
const ERASURE_ENTRY_KINDS: [&str; 3] = ["match_data", "keep_data", "deny_fence"];
const ERASURE_MODES: [&str; 4] = ["none", "retire_org", "retire_project", "historical_range"];

fn parse_replica_event(
    ev: &str,
    obj: &mut BTreeMap<String, JsonValue>,
    ctx: &str,
) -> Result<ReplicaEvent, ScheduleError> {
    match ev {
        "propose" => Ok(ReplicaEvent::Propose {
            batch: take_nonempty_string(obj, "batch", ctx)?,
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "tick" => Ok(ReplicaEvent::Tick {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "deliver" => Ok(ReplicaEvent::Deliver {
            from: take_nonempty_string(obj, "from", ctx)?,
            kind: take_enum(obj, "kind", &REPLICA_MSG_KINDS, ctx)?,
            term: take_u64(obj, "term", ctx)?,
            to: take_nonempty_string(obj, "to", ctx)?,
        }),
        "drop" => Ok(ReplicaEvent::Drop {
            from: take_nonempty_string(obj, "from", ctx)?,
            kind: take_enum(obj, "kind", &REPLICA_MSG_KINDS, ctx)?,
            term: take_u64(obj, "term", ctx)?,
            to: take_nonempty_string(obj, "to", ctx)?,
        }),
        "duplicate" => Ok(ReplicaEvent::Duplicate {
            from: take_nonempty_string(obj, "from", ctx)?,
            kind: take_enum(obj, "kind", &REPLICA_MSG_KINDS, ctx)?,
            term: take_u64(obj, "term", ctx)?,
            to: take_nonempty_string(obj, "to", ctx)?,
        }),
        "persist_done" => Ok(ReplicaEvent::PersistDone {
            node: take_nonempty_string(obj, "node", ctx)?,
            ok: take_bool(obj, "ok", ctx)?,
        }),
        "apply_done" => Ok(ReplicaEvent::ApplyDone {
            cut: take_u64(obj, "cut", ctx)?,
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "crash" => Ok(ReplicaEvent::Crash {
            node: take_nonempty_string(obj, "node", ctx)?,
            survive: parse_survive(obj, &REPLICA_SURVIVE_FILES, ctx)?,
        }),
        "restart" => Ok(ReplicaEvent::Restart {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "partition" => Ok(ReplicaEvent::Partition {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "heal" => Ok(ReplicaEvent::Heal {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "read" => Ok(ReplicaEvent::Read {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        other => Err(ScheduleError::new(format!(
            "{ctx}: unknown replica event `{other}`"
        ))),
    }
}

fn parse_snapshot_event(
    ev: &str,
    obj: &mut BTreeMap<String, JsonValue>,
    ctx: &str,
) -> Result<SnapshotEvent, ScheduleError> {
    match ev {
        "commit_entry" => Ok(SnapshotEvent::CommitEntry {
            idx: take_u64(obj, "idx", ctx)?,
            term: take_u64(obj, "term", ctx)?,
        }),
        "leader_cut" => Ok(SnapshotEvent::LeaderCut {
            cut: take_u64(obj, "cut", ctx)?,
            retain_tail: take_bool(obj, "retain_tail", ctx)?,
        }),
        "leader_term" => Ok(SnapshotEvent::LeaderTerm {
            term: take_u64(obj, "term", ctx)?,
        }),
        "deliver_chunk" => Ok(SnapshotEvent::DeliverChunk {
            chunk: take_u64(obj, "chunk", ctx)?,
            cut: take_u64(obj, "cut", ctx)?,
            group: take_nonempty_string(obj, "group", ctx)?,
            id: take_u64(obj, "id", ctx)?,
            term: take_u64(obj, "term", ctx)?,
        }),
        "drop_chunk" => Ok(SnapshotEvent::DropChunk {
            chunk: take_u64(obj, "chunk", ctx)?,
            id: take_u64(obj, "id", ctx)?,
        }),
        "duplicate_chunk" => Ok(SnapshotEvent::DuplicateChunk {
            chunk: take_u64(obj, "chunk", ctx)?,
            id: take_u64(obj, "id", ctx)?,
        }),
        "inject_stale" => Ok(SnapshotEvent::InjectStale {
            kind: take_enum(obj, "kind", &SNAPSHOT_STALE_KINDS, ctx)?,
        }),
        "deliver_append" => Ok(SnapshotEvent::DeliverAppend {
            idx: take_u64(obj, "idx", ctx)?,
            term: take_u64(obj, "term", ctx)?,
        }),
        "deliver_ack" => Ok(SnapshotEvent::DeliverAck {
            cut: take_u64(obj, "cut", ctx)?,
            id: take_u64(obj, "id", ctx)?,
            inc: take_u64(obj, "inc", ctx)?,
        }),
        "stage_files_sync" => Ok(SnapshotEvent::StageFilesSync {
            generation: take_u64(obj, "gen", ctx)?,
            ok: take_bool(obj, "ok", ctx)?,
        }),
        "stage_dirs_sync" => Ok(SnapshotEvent::StageDirsSync {
            generation: take_u64(obj, "gen", ctx)?,
            ok: take_bool(obj, "ok", ctx)?,
        }),
        "root_dir_sync" => Ok(SnapshotEvent::RootDirSync {
            generation: take_u64(obj, "gen", ctx)?,
            ok: take_bool(obj, "ok", ctx)?,
        }),
        "crash" => Ok(SnapshotEvent::Crash {
            node: take_nonempty_string(obj, "node", ctx)?,
            survive: parse_survive(obj, &SNAPSHOT_SURVIVE_FILES, ctx)?,
        }),
        "restart" => Ok(SnapshotEvent::Restart {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "wipe_disk" => Ok(SnapshotEvent::WipeDisk {
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        "rejoin" => Ok(SnapshotEvent::Rejoin {
            inc: take_u64(obj, "inc", ctx)?,
            node: take_nonempty_string(obj, "node", ctx)?,
        }),
        other => Err(ScheduleError::new(format!(
            "{ctx}: unknown snapshot event `{other}`"
        ))),
    }
}

fn parse_membership_event(
    ev: &str,
    obj: &mut BTreeMap<String, JsonValue>,
    ctx: &str,
) -> Result<MembershipEvent, ScheduleError> {
    match ev {
        "add_learner" => Ok(MembershipEvent::AddLearner {
            inc: take_u64(obj, "inc", ctx)?,
            node: take_nonempty_string(obj, "node", ctx)?,
            raft_id: take_u64(obj, "raft_id", ctx)?,
            replace: take_u64(obj, "replace", ctx)?,
        }),
        "bad_format" => Ok(MembershipEvent::BadFormat {
            raft_id: take_u64(obj, "raft_id", ctx)?,
        }),
        "elect" => Ok(MembershipEvent::Elect {
            leader: take_u64(obj, "leader", ctx)?,
            term: take_u64(obj, "term", ctx)?,
        }),
        "handshake" => Ok(MembershipEvent::Handshake {
            format: take_enum(obj, "format", &MEMBERSHIP_FORMATS, ctx)?,
            raft_id: take_u64(obj, "raft_id", ctx)?,
        }),
        "install_snapshot" => Ok(MembershipEvent::InstallSnapshot {
            cut: take_u64(obj, "cut", ctx)?,
            raft_id: take_u64(obj, "raft_id", ctx)?,
        }),
        "lag_voter" => Ok(MembershipEvent::LagVoter {
            raft_id: take_u64(obj, "raft_id", ctx)?,
        }),
        "local_layout" => Ok(MembershipEvent::LocalLayout {
            node: take_nonempty_string(obj, "node", ctx)?,
            rev: take_u64(obj, "rev", ctx)?,
        }),
        "propose_data" => Ok(MembershipEvent::ProposeData {
            term: take_u64(obj, "term", ctx)?,
        }),
        "propose_joint" => Ok(MembershipEvent::ProposeJoint {
            new_id: take_u64(obj, "new_id", ctx)?,
            old_id: take_u64(obj, "old_id", ctx)?,
        }),
        "propose_leave" => Ok(MembershipEvent::ProposeLeave {
            term: take_u64(obj, "term", ctx)?,
        }),
        "propose_remove" => Ok(MembershipEvent::ProposeRemove {
            old_id: take_u64(obj, "old_id", ctx)?,
        }),
        "replicate" => Ok(MembershipEvent::Replicate {
            idx: take_u64(obj, "idx", ctx)?,
            raft_id: take_u64(obj, "raft_id", ctx)?,
        }),
        "step_down" => Ok(MembershipEvent::StepDown {
            leader: take_u64(obj, "leader", ctx)?,
            term: take_u64(obj, "term", ctx)?,
        }),
        "wipe_voter" => Ok(MembershipEvent::WipeVoter {
            raft_id: take_u64(obj, "raft_id", ctx)?,
        }),
        other => Err(ScheduleError::new(format!(
            "{ctx}: unknown membership event `{other}`"
        ))),
    }
}

fn parse_composed_event(
    ev: &str,
    obj: &mut BTreeMap<String, JsonValue>,
    ctx: &str,
) -> Result<ComposedEvent, ScheduleError> {
    match ev {
        "begin_saga" => Ok(ComposedEvent::BeginSaga {
            epoch: take_u64(obj, "epoch", ctx)?,
            kind: take_enum(obj, "kind", &COMPOSED_SAGA_KINDS, ctx)?,
        }),
        "commit_barrier" => Ok(ComposedEvent::CommitBarrier {
            epoch: take_u64(obj, "epoch", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "deliver_effect" => Ok(ComposedEvent::DeliverEffect {
            idx: take_u64(obj, "idx", ctx)?,
            res: take_nonempty_string(obj, "res", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "deliver_fence" => Ok(ComposedEvent::DeliverFence {
            res: take_nonempty_string(obj, "res", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "deliver_proposal" => Ok(ComposedEvent::DeliverProposal {
            res: take_nonempty_string(obj, "res", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "drop_call" => Ok(ComposedEvent::DropCall {
            kind: take_enum(obj, "kind", &COMPOSED_CALL_KINDS, ctx)?,
            res: take_nonempty_string(obj, "res", ctx)?,
        }),
        "join_ready" => Ok(ComposedEvent::JoinReady {
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "join_start" => Ok(ComposedEvent::JoinStart {
            mode: take_enum(obj, "mode", &COMPOSED_JOIN_MODES, ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "propose_batch" => Ok(ComposedEvent::ProposeBatch {
            res: take_nonempty_string(obj, "res", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "read_evidence" => Ok(ComposedEvent::ReadEvidence {
            res: take_nonempty_string(obj, "res", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
            source: take_enum(obj, "source", &COMPOSED_EVIDENCE_SOURCES, ctx)?,
        }),
        "reserve" => Ok(ComposedEvent::Reserve {
            epoch: take_u64(obj, "epoch", ctx)?,
            res: take_nonempty_string(obj, "res", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "router_crash" => Ok(ComposedEvent::RouterCrash),
        "router_restart" => Ok(ComposedEvent::RouterRestart),
        "slot_apply" => Ok(ComposedEvent::SlotApply {
            idx: take_u64(obj, "idx", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "slot_down" => Ok(ComposedEvent::SlotDown {
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "slot_heal" => Ok(ComposedEvent::SlotHeal {
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "slot_snapshot" => Ok(ComposedEvent::SlotSnapshot {
            cut: take_u64(obj, "cut", ctx)?,
            slot: take_nonempty_string(obj, "slot", ctx)?,
        }),
        "start_cancel" => Ok(ComposedEvent::StartCancel {
            res: take_nonempty_string(obj, "res", ctx)?,
        }),
        "timeout" => Ok(ComposedEvent::Timeout {
            res: take_nonempty_string(obj, "res", ctx)?,
        }),
        other => Err(ScheduleError::new(format!(
            "{ctx}: unknown composed event `{other}`"
        ))),
    }
}

fn parse_erasure_event(
    ev: &str,
    obj: &mut BTreeMap<String, JsonValue>,
    ctx: &str,
) -> Result<ErasureEvent, ScheduleError> {
    match ev {
        "append_entry" => Ok(ErasureEvent::AppendEntry {
            idx: take_u64(obj, "idx", ctx)?,
            kind: take_enum(obj, "kind", &ERASURE_ENTRY_KINDS, ctx)?,
            mode: take_enum(obj, "mode", &ERASURE_MODES, ctx)?,
        }),
        "apply" => Ok(ErasureEvent::Apply {
            idx: take_u64(obj, "idx", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "build_snap" => Ok(ErasureEvent::BuildSnap {
            cut: take_u64(obj, "cut", ctx)?,
            deny_epoch: take_u64(obj, "deny_epoch", ctx)?,
            id: take_u64(obj, "id", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "close_reader" => Ok(ErasureEvent::CloseReader {
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "confirm_disk_gone" => Ok(ErasureEvent::ConfirmDiskGone {
            inc: take_u64(obj, "inc", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "ctrl_install_snap" => Ok(ErasureEvent::CtrlInstallSnap),
        "ctrl_scrub_gen" => Ok(ErasureEvent::CtrlScrubGen {
            generation: take_u64(obj, "gen", ctx)?,
        }),
        "discard_stale_snap" => Ok(ErasureEvent::DiscardStaleSnap {
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "hold_erase" => Ok(ErasureEvent::HoldErase {
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "install_snap" => Ok(ErasureEvent::InstallSnap {
            cut: take_u64(obj, "cut", ctx)?,
            id: take_u64(obj, "id", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "issue_receipt" => Ok(ErasureEvent::IssueReceipt {
            read_point: take_u64(obj, "read_point", ctx)?,
        }),
        "open_reader" => Ok(ErasureEvent::OpenReader {
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "reclaim" => Ok(ErasureEvent::Reclaim {
            generation: take_u64(obj, "gen", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "refuse_snap" => Ok(ErasureEvent::RefuseSnap {
            id: take_u64(obj, "id", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "replace_disk" => Ok(ErasureEvent::ReplaceDisk {
            new_inc: take_u64(obj, "new_inc", ctx)?,
            old_inc: take_u64(obj, "old_inc", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "replicate" => Ok(ErasureEvent::Replicate {
            idx: take_u64(obj, "idx", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "stage_stale_snap" => Ok(ErasureEvent::StageStaleSnap {
            id: take_u64(obj, "id", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "switch_gen" => Ok(ErasureEvent::SwitchGen {
            cut: take_u64(obj, "cut", ctx)?,
            generation: take_u64(obj, "gen", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "voter_ack" => Ok(ErasureEvent::VoterAck {
            cut: take_u64(obj, "cut", ctx)?,
            generation: take_u64(obj, "gen", ctx)?,
            inc: take_u64(obj, "inc", ctx)?,
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "voter_down" => Ok(ErasureEvent::VoterDown {
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        "voter_up" => Ok(ErasureEvent::VoterUp {
            voter: take_nonempty_string(obj, "voter", ctx)?,
        }),
        other => Err(ScheduleError::new(format!(
            "{ctx}: unknown erasure event `{other}`"
        ))),
    }
}

// ------------------------------------------------------------------------------------------------
// Field extraction helpers
// ------------------------------------------------------------------------------------------------

fn into_object(val: JsonValue, ctx: &str) -> Result<BTreeMap<String, JsonValue>, ScheduleError> {
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(ScheduleError::new(format!("{ctx}: expected JSON object"))),
    }
}

fn into_array(val: JsonValue, ctx: &str) -> Result<Vec<JsonValue>, ScheduleError> {
    match val {
        JsonValue::Array(arr) => Ok(arr),
        _ => Err(ScheduleError::new(format!("{ctx}: expected JSON array"))),
    }
}

fn into_string(val: JsonValue, ctx: &str) -> Result<String, ScheduleError> {
    match val {
        JsonValue::String(s) => Ok(s),
        _ => Err(ScheduleError::new(format!("{ctx}: expected JSON string"))),
    }
}

fn into_nonempty_string(val: JsonValue, ctx: &str) -> Result<String, ScheduleError> {
    let s = into_string(val, ctx)?;
    if s.is_empty() {
        return Err(ScheduleError::new(format!(
            "{ctx}: expected non-empty JSON string"
        )));
    }
    Ok(s)
}

fn take_string(
    obj: &mut BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
) -> Result<String, ScheduleError> {
    let val = obj
        .remove(field)
        .ok_or_else(|| ScheduleError::new(format!("{ctx}: missing field `{field}`")))?;
    into_string(val, &format!("{ctx}.{field}"))
}

fn take_nonempty_string(
    obj: &mut BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
) -> Result<String, ScheduleError> {
    let val = obj
        .remove(field)
        .ok_or_else(|| ScheduleError::new(format!("{ctx}: missing field `{field}`")))?;
    into_nonempty_string(val, &format!("{ctx}.{field}"))
}

fn take_enum(
    obj: &mut BTreeMap<String, JsonValue>,
    field: &str,
    allowed: &[&str],
    ctx: &str,
) -> Result<String, ScheduleError> {
    let s = take_nonempty_string(obj, field, ctx)?;
    if allowed.contains(&s.as_str()) {
        Ok(s)
    } else {
        Err(ScheduleError::new(format!(
            "{ctx}.{field}: unexpected value `{s}`, expected one of {allowed:?}"
        )))
    }
}

fn take_bool(
    obj: &mut BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
) -> Result<bool, ScheduleError> {
    let val = obj
        .remove(field)
        .ok_or_else(|| ScheduleError::new(format!("{ctx}: missing field `{field}`")))?;
    match val {
        JsonValue::Bool(b) => Ok(b),
        _ => Err(ScheduleError::new(format!(
            "{ctx}.{field}: expected boolean"
        ))),
    }
}

fn take_u64(
    obj: &mut BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
) -> Result<u64, ScheduleError> {
    let val = obj
        .remove(field)
        .ok_or_else(|| ScheduleError::new(format!("{ctx}: missing field `{field}`")))?;
    match val {
        JsonValue::Int(n) if n >= 0 => Ok(n as u64),
        _ => Err(ScheduleError::new(format!(
            "{ctx}.{field}: expected non-negative integer"
        ))),
    }
}

fn ensure_no_extra_keys(obj: &BTreeMap<String, JsonValue>, ctx: &str) -> Result<(), ScheduleError> {
    if let Some(extra) = obj.keys().next() {
        return Err(ScheduleError::new(format!(
            "{ctx}: unexpected extra field `{extra}`"
        )));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Zero-dependency strict JSON parser (RFC 8259 integers, strings, booleans, null, arrays, objects)
// ------------------------------------------------------------------------------------------------

struct JsonParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

const MAX_JSON_DEPTH: usize = 64;

fn parse_json(text: &str) -> Result<JsonValue, ScheduleError> {
    let mut parser = JsonParser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ScheduleError::new(format!(
            "unexpected trailing token at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, ScheduleError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| ScheduleError::new("unexpected end of JSON"))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_int(),
            other => Err(ScheduleError::new(format!(
                "unexpected byte 0x{other:02x} at byte {}",
                self.pos
            ))),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, ScheduleError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ScheduleError::new(format!(
                "invalid literal at byte {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, ScheduleError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(ScheduleError::new("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ScheduleError::new(format!(
                    "expected object key string at byte {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ScheduleError::new(format!(
                    "expected `:` after object key at byte {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(ScheduleError::new(format!("duplicate JSON key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(ScheduleError::new(format!(
                        "expected `,` or `}}` at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, ScheduleError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(ScheduleError::new("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(arr));
                }
                _ => {
                    return Err(ScheduleError::new(format!(
                        "expected `,` or `]` at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ScheduleError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| ScheduleError::new("unterminated escape in JSON string"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(ScheduleError::new(
                                        "unpaired high UTF-16 surrogate in JSON string",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ScheduleError::new(
                                        "invalid low UTF-16 surrogate in JSON string",
                                    ));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| ScheduleError::new("invalid Unicode scalar"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    ScheduleError::new("invalid Unicode escape in JSON string")
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(ScheduleError::new(format!(
                                "invalid escape `\\{}` in JSON string",
                                other as char
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ScheduleError::new(format!(
                        "unescaped control character in JSON string at byte {}",
                        self.pos
                    )));
                }
                _ => {
                    let ch = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| ScheduleError::new("unterminated JSON string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ScheduleError::new("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ScheduleError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| ScheduleError::new("truncated \\uXXXX escape"))?;
        self.pos += 4;
        let hex = core::str::from_utf8(slice)
            .map_err(|_| ScheduleError::new("invalid \\uXXXX escape"))?;
        u16::from_str_radix(hex, 16)
            .map_err(|_| ScheduleError::new(format!("invalid hex escape `{hex}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, ScheduleError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(ScheduleError::new(format!(
                        "leading zero in JSON number at byte {start}"
                    )));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ScheduleError::new(format!(
                    "invalid JSON number at byte {start}"
                )));
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(ScheduleError::new(format!(
                "floating-point numbers are not valid in schedules (byte {start})"
            )));
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ScheduleError::new("invalid UTF-8 in number"))?;
        let n: i64 = s
            .parse()
            .map_err(|_| ScheduleError::new(format!("integer `{s}` out of range")))?;
        Ok(JsonValue::Int(n))
    }
}
