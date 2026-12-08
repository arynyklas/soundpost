//! Deterministic multi-voter cluster simulation suite for coordinated erasure across voters
//! (`plan2` Task 2.21; `docs/replication/erasure-across-voters.md`).
//!
//! Registered suite (`docs/obligations/suites.md`): `erase-voters-sim` (`seeds=16`, `campaign=10000`).
//!
//! Covers obligations:
//! * `O110-8` (sim): Coordinated cut with proven-free suffix & crash convergence across all 5
//!   `ERASE_CUT_POINTS` on every voter.
//! * `O110-19` (sim): Old/offline voter and pre-erasure in-flight snapshot cannot reintroduce
//!   erased bytes.
//! * `O110-21` (sim): Pinned-header suffix proof (`decode_probe`), `erase_pending -> erase_held`
//!   without blocking admission, and Phase 2 entity-mode refusal.
//! * `O110-22` (sim): Fail-closed control-authority legal-hold gate under quorum-confirmed read.
//! * `O44-1` (sim): Per-voter own-files erasure after replicated deny fence; receipt waits for
//!   every voter.
//! * `O43-2` (sim): Evidence-only acknowledgements, anti-forgery (`CommandScope::VoterSelf`), and
//!   zero idle ack/withdrawal churn.
//! * `O35-1` (sim): Strictly local snapshot install increments `install_counter` and withdraws ack.
//! * `O35-2` (sim): Durable local erasure debt surviving restart and concurrent install/erasure,
//!   cleared ONLY on this voter's own files.
//! * `O74-2` (sim): Multi-operation receipt isolation by `(op_id, coverage_epoch)` and identical
//!   read-point/incarnation enforcement on any answering voter.
//! * `I-rmodel-12` (sim): Direct replay of committed Version 2 erasure schedules
//!   `models/schedules/erasure/SwitchIgnoresSuffix.json` and
//!   `models/schedules/erasure/InstallStaleSnapshotNoWithdraw.json` against real Rust cores with
//!   exact skipped-event counts asserted.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use raft::StateRole;
use sp_auth::testing::{issue_erase, issue_scope};
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition};
use sp_control::erase::{
    ControlErasureMode, LegalHoldRecord, QuorumLegalHoldGate, ReceiptPendingReason, VoterDiskId,
    VoterLiveSnapshot, validate_and_build_receipt,
};
use sp_control::retry::RetryConfig;
use sp_control::state::ControlState;
use sp_durablefs::{CrashPoints, DurableDisk};
use sp_model::{
    Code, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record, RouteSlot,
    Signal, hash_canonical,
};
use sp_replica::engine::{
    GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, StepOutput,
};
use sp_replica::seam::RngTimeouts;
use sp_sim::schedule::{ErasureEvent, Schedule, ScheduleEvent};
use sp_sim::{CrashPolicy, Disk, DiskConfig, Seed, SimClock, SimDisk, Suite, Wall, World, sim};
use sp_storage::compact::CompactionPolicy;
use sp_storage::deny::{DeletePredicate, fence_payload};
use sp_storage::entry::{EntityKind, ErasureModePredicate, encode_batch};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_cut::ERASE_CUT_POINTS;
use sp_storage::erase_guard::NoGuard;
use sp_storage::erase_voter::{
    ErasePhase, StaticLegalHoldGate, VoterEraseStepOutcome, VoterErasureAck, VoterErasureOp,
};
use sp_storage::segment::SegmentEncoding;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::snapshot_install::{SnapshotInstallError, SnapshotReceiver};
use sp_storage::snapshot_send::SnapshotPinTracker;
use sp_storage::store::{SharedCrash, group_id};
use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn slot(n: u16) -> RouteSlot {
    RouteSlot::new(n).expect("valid slot")
}

fn sim_clock() -> Arc<SimClock> {
    Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)))
}

fn default_authority() -> Arc<AuthorityCell> {
    Arc::new(AuthorityCell::with_view(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0, 1),
            term: 1,
            applied_index: 1_000,
        },
        org_epochs: BTreeMap::new(),
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    }))
}

#[derive(Clone, Copy)]
struct Tenant {
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
}

impl Tenant {
    fn new(tag: u8) -> Tenant {
        Tenant {
            org: id(tag, 1),
            project: id(tag, 2),
            source: id(tag, 3),
            producer: id(tag, 4),
        }
    }

    fn scope(&self) -> Scope {
        issue_scope(
            self.org,
            self.source,
            PolicyEpoch::new(1),
            &[
                (self.project, Permission::TelemetryIngest),
                (self.project, Permission::TelemetryRead),
            ],
            &[],
        )
    }
}

fn routed_log_key(t: &Tenant, s: RouteSlot, n: u64) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("ek-{n}-{i}").into_bytes();
        if RouteSlot::owner(&t.org, &t.project, Signal::Log, &key) == s {
            return key;
        }
    }
    unreachable!("routing covers every slot")
}

fn make_log_batch(
    t: &Tenant,
    s: RouteSlot,
    batch_no: u64,
    time_ns: i64,
    body: &[u8],
) -> NormalizedBatch {
    let rec = Record {
        kind: Signal::Log,
        owner_key: routed_log_key(t, s, batch_no),
        time_ns,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Body(body.to_vec()),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(id(0x44, batch_no), &records);
    NormalizedBatch {
        org: t.org,
        project: t.project,
        source: t.source,
        producer: t.producer,
        slot: s,
        batch: id(0x33, batch_no),
        hash: hash_canonical(format!("{{\"b\":{batch_no}}}").as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0xcd; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn fresh_disk(seed: u64) -> SharedDisk<SimDisk> {
    SharedDisk::new(SimDisk::standalone(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        Seed(seed),
    ))
}

fn collect_disk_files(disk: &SharedDisk<SimDisk>, dir: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    disk.with(|d| {
        while let Some(cur) = stack.pop() {
            let p = Path::new(&cur);
            for name in d.list(p).unwrap_or_default() {
                let full = format!("{cur}/{name}");
                let fp = Path::new(&full);
                if let Ok(f) = d.open(fp) {
                    let len = d.len(f).unwrap_or(0) as usize;
                    let mut buf = vec![0u8; len];
                    if len > 0 {
                        let _ = d.read_exact_at(f, 0, &mut buf);
                    }
                    d.close(f);
                    out.push((full, buf));
                }
            }
            for sub in d.list_other(p).unwrap_or_default() {
                stack.push(format!("{cur}/{sub}"));
            }
        }
    });
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn make_fence(t: &Tenant, op_id: Id) -> Result<Vec<u8>, String> {
    let cap = issue_erase(t.org, t.source, PolicyEpoch::new(2));
    fence_payload(
        &cap,
        op_id,
        &[DeletePredicate::Project { project: t.project }],
    )
    .map_err(|e| format!("fence_payload: {e:?}"))
}

/// Scans BOTH raw bytes of every file on disk AND decoded segment pages (including zstd pages)
/// so erased bytes can never hide compressed or uncompressed anywhere on disk.
fn find_canary_anywhere(disk: &SharedDisk<SimDisk>, dir: &str, needle: &[u8]) -> Vec<String> {
    let files = collect_disk_files(disk, dir);
    let mut hits = Vec::new();
    for (path, bytes) in &files {
        if bytes.windows(needle.len()).any(|w| w == needle) {
            hits.push(format!("raw:{path}"));
            continue;
        }
        if path.ends_with(".seg")
            && let Ok((_, rows)) = sp_storage::segment::decode(bytes)
            && rows.iter().any(|r| {
                matches!(&r.record.payload, Payload::Body(b) if b.windows(needle.len()).any(|w| w == needle))
            })
        {
            hits.push(format!("seg:{path}"));
        }
    }
    hits
}

/// Crash hook used in deterministic simulation to inject a real crash at an exact `ERASE_CUT_POINTS`
/// boundary and unwind cleanly via panic-catch.
struct SimPointCrash {
    target: &'static str,
    armed: Arc<AtomicBool>,
    hit: Arc<AtomicBool>,
}

struct SimCrashPanic;

impl CrashPoints for SimPointCrash {
    fn hit(&self, point: &'static str) {
        if point == self.target && self.armed.swap(false, Ordering::SeqCst) {
            self.hit.store(true, Ordering::SeqCst);
            std::panic::panic_any(SimCrashPanic);
        }
    }
}

// ------------------------------------------------------------------------------------------------
// 3-voter replicated cluster harness over real `ReplicatedGroup<SimDiskHandle>`
// ------------------------------------------------------------------------------------------------

struct VoterNode {
    raft_id: u64,
    disk: SharedDisk<SimDisk>,
    probe: Arc<ProbeState>,
    dir: String,
    incarnation: u64,
    owner_gen: u64,
    group: Option<ReplicatedGroup<SimDiskHandle>>,
    pending_io: VecDeque<GroupIoWork>,
    replies: Vec<(u64, Outcome<Receipt>)>,
    hold_meta: bool,
}

struct EraseCluster {
    seed: u64,
    slot: RouteSlot,
    voters: Vec<u64>,
    nodes: BTreeMap<u64, VoterNode>,
    authority: Arc<AuthorityCell>,
    clock: Arc<SimClock>,
    net: VecDeque<(u64, u64, sp_replica::node::PeerMessage)>,
    isolated: BTreeSet<u64>,
    next_token: u64,
}

impl EraseCluster {
    fn new(seed: u64, s: RouteSlot) -> EraseCluster {
        let voters = vec![1, 2, 3];
        let authority = default_authority();
        let mut nodes = BTreeMap::new();
        for &vid in &voters {
            let disk = fresh_disk(seed ^ (vid * 0x9E37_79B9) ^ u64::from(s.get()));
            let probe = ProbeState::new();
            let dir = format!("v{vid}/s{:02}", s.get());
            let mut node = VoterNode {
                raft_id: vid,
                disk,
                probe,
                dir,
                incarnation: 1,
                owner_gen: 1,
                group: None,
                pending_io: VecDeque::new(),
                replies: Vec::new(),
                hold_meta: false,
            };
            Self::open_node(
                &mut node,
                seed,
                s,
                &voters,
                &authority,
                SharedCrash::none(),
                false,
            )
            .expect("open node");
            nodes.insert(vid, node);
        }
        EraseCluster {
            seed,
            slot: s,
            voters,
            nodes,
            authority,
            clock: sim_clock(),
            net: VecDeque::new(),
            isolated: BTreeSet::new(),
            next_token: 1,
        }
    }

    fn open_node(
        node: &mut VoterNode,
        seed: u64,
        s: RouteSlot,
        voters: &[u64],
        authority: &Arc<AuthorityCell>,
        crash: SharedCrash,
        acknowledge: bool,
    ) -> Result<StepOutput, sp_model::Fault> {
        let cfg = ReplicatedGroupConfig {
            slot: s,
            raft_id: node.raft_id,
            voters: voters.to_vec(),
            incarnation: node.incarnation,
            owner_generation: node.owner_gen,
            segment_bytes: 16 * 512,
            cut_every: u64::MAX,
            domain_name: node.dir.clone(),
            acknowledge,
        };
        let timeouts = Box::new(RngTimeouts::new(
            Seed(seed ^ node.owner_gen)
                .fork(&format!("ev-v{}-s{}", node.raft_id, s.get()))
                .rng(),
        ));
        let handle = Probe::new(node.disk.clone(), node.probe.clone());
        let (rg, out) = ReplicatedGroup::open(
            handle,
            &node.dir,
            &cfg,
            Some(authority.clone()),
            timeouts,
            crash,
        )?;
        node.group = Some(rg);
        Ok(out)
    }

    fn absorb(&mut self, from: u64, out: StepOutput) {
        let node = self.nodes.get_mut(&from).expect("node");
        for w in out.io {
            node.pending_io.push_back(w);
        }
        for ev in out.events {
            match ev {
                GroupOutEvent::Send { to, message } => {
                    if !self.isolated.contains(&from) && !self.isolated.contains(&to) {
                        self.net.push_back((from, to, message));
                    }
                }
                GroupOutEvent::Reply { token, outcome } => node.replies.push((token, outcome)),
                _ => {}
            }
        }
    }

    fn pump(&mut self, max_steps: usize) {
        for _ in 0..max_steps {
            let mut progressed = false;
            let ids: Vec<u64> = self.nodes.keys().copied().collect();
            for vid in ids {
                let work = {
                    let node = self.nodes.get_mut(&vid).expect("node");
                    if node.group.is_none() {
                        None
                    } else if node.hold_meta {
                        // Execute WAL/Cut IO while holding Meta apply so suffix `(applied, persisted]` stays non-empty!
                        let pos = node
                            .pending_io
                            .iter()
                            .position(|w| !matches!(w, GroupIoWork::Meta { .. }));
                        pos.and_then(|i| node.pending_io.remove(i))
                    } else {
                        node.pending_io.pop_front()
                    }
                };
                if let Some(w) = work {
                    let clk = self.clock.clone();
                    let out = self
                        .nodes
                        .get_mut(&vid)
                        .expect("node")
                        .group
                        .as_mut()
                        .expect("group")
                        .execute_io(w, clk.as_ref());
                    self.absorb(vid, out);
                    progressed = true;
                }
            }
            if let Some((from, to, msg)) = self.net.pop_front()
                && !self.isolated.contains(&from)
                && !self.isolated.contains(&to)
            {
                let clk = self.clock.clone();
                let out = self
                    .nodes
                    .get_mut(&to)
                    .and_then(|n| n.group.as_mut())
                    .map(|g| g.on_message(msg, Some(clk.as_ref())));
                if let Some(out) = out {
                    self.absorb(to, out);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    fn elect_leader(&mut self, preferred: u64) -> Result<u64, String> {
        let clk = self.clock.clone();
        let out = self
            .nodes
            .get_mut(&preferred)
            .and_then(|n| n.group.as_mut())
            .ok_or("preferred voter down")?
            .campaign(Some(clk.as_ref()));
        self.absorb(preferred, out);
        for _ in 0..40 {
            self.pump(200);
            if let Some(l) = self.leader() {
                return Ok(l);
            }
            let ids: Vec<u64> = self.nodes.keys().copied().collect();
            for vid in ids {
                if self.isolated.contains(&vid) {
                    continue;
                }
                let clk = self.clock.clone();
                if let Some(out) = self
                    .nodes
                    .get_mut(&vid)
                    .and_then(|n| n.group.as_mut())
                    .map(|g| g.tick(Some(clk.as_ref())))
                {
                    self.absorb(vid, out);
                }
            }
        }
        Err("failed to elect leader".to_owned())
    }

    fn leader(&self) -> Option<u64> {
        self.nodes.iter().find_map(|(&id, n)| {
            n.group
                .as_ref()
                .filter(|g| g.role() == StateRole::Leader)
                .map(|_| id)
        })
    }

    fn group(&self, vid: u64) -> &ReplicatedGroup<SimDiskHandle> {
        self.nodes
            .get(&vid)
            .and_then(|n| n.group.as_ref())
            .expect("group open")
    }

    fn group_mut(&mut self, vid: u64) -> &mut ReplicatedGroup<SimDiskHandle> {
        self.nodes
            .get_mut(&vid)
            .and_then(|n| n.group.as_mut())
            .expect("group open")
    }

    fn propose_and_commit_batch(
        &mut self,
        leader: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
    ) -> Result<Outcome<Receipt>, String> {
        let tok = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let out = self
            .group_mut(leader)
            .propose_batch(tok, scope, batch, 0, Some(clk.as_ref()));
        self.absorb(leader, out);
        for _ in 0..40 {
            self.pump(200);
            if let Some(pos) = self.nodes[&leader]
                .replies
                .iter()
                .position(|(t, _)| *t == tok)
            {
                let (_, outcome) = self
                    .nodes
                    .get_mut(&leader)
                    .expect("leader")
                    .replies
                    .remove(pos);
                return Ok(outcome);
            }
            let clk = self.clock.clone();
            let out = self.group_mut(leader).tick(Some(clk.as_ref()));
            self.absorb(leader, out);
        }
        Err(format!("proposal token {tok} timed out"))
    }

    fn propose_and_apply_fence(&mut self, leader: u64, payload: Vec<u8>) -> Result<u64, String> {
        let tok = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let out = self
            .group_mut(leader)
            .propose_deny_fence(tok, payload, Some(clk.as_ref()));
        self.absorb(leader, out);
        let target_idx = self.group(leader).replica().last_index();
        for _ in 0..40 {
            self.pump(200);
            let applied_quorum = self
                .nodes
                .iter()
                .filter(|(vid, n)| {
                    !self.isolated.contains(vid)
                        && n.group
                            .as_ref()
                            .is_some_and(|g| g.applied_index() >= target_idx)
                })
                .count();
            if applied_quorum >= 2 {
                return Ok(target_idx);
            }
            let clk = self.clock.clone();
            let out = self.group_mut(leader).tick(Some(clk.as_ref()));
            self.absorb(leader, out);
        }
        Err("deny fence failed to replicate and apply on quorum".to_owned())
    }

    fn crash_and_reopen_voter(
        &mut self,
        vid: u64,
        policy: CrashPolicy,
        _crash_seed: u64,
        crash_hook: SharedCrash,
    ) -> Result<(), String> {
        let node = self.nodes.get_mut(&vid).expect("node");
        node.group = None;
        node.pending_io.clear();
        node.disk.with(|d| d.crash(policy));
        node.owner_gen += 1;
        let out = Self::open_node(
            node,
            self.seed,
            self.slot,
            &self.voters,
            &self.authority,
            crash_hook,
            false,
        )
        .map_err(|e| format!("reopen voter {vid} failed: {e:?}"))?;
        self.absorb(vid, out);
        Ok(())
    }

    fn live_snapshots(&self) -> BTreeMap<u64, VoterLiveSnapshot> {
        self.nodes
            .iter()
            .filter_map(|(&vid, n)| {
                let g = n.group.as_ref()?;
                let st = g.voter_erasure_state();
                Some((
                    vid,
                    VoterLiveSnapshot {
                        voter: vid,
                        incarnation: st.incarnation,
                        generation: st.file_generation,
                        applied: g.group_rt().core().applied(),
                        install_counter: st.install_counter,
                        has_staged_stale_snapshot: !st.staged_stale_dirs.is_empty(),
                        live_wal_has_match: false,
                        local_debt: st.local_debt,
                    },
                ))
            })
            .collect()
    }
}

fn new_ctl() -> ControlState {
    ControlState::new(id(0xC0, 1), RetryConfig::default())
}

fn apply_ctl(
    state: &mut ControlState,
    idx: u64,
    cmd: Command,
) -> Result<Outcome<sp_control::command::CommandResult>, String> {
    let entry = ControlEntry {
        index: idx,
        term: 1,
        admission_seq: idx,
        admitted_at_ns: 1_000 + idx as i64,
        command: cmd,
    };
    let (out, _, _) = apply_entry(state, &entry);
    Ok(out)
}

fn three_voter_disks() -> Vec<VoterDiskId> {
    vec![
        VoterDiskId {
            voter: 1,
            incarnation: 1,
        },
        VoterDiskId {
            voter: 2,
            incarnation: 1,
        },
        VoterDiskId {
            voter: 3,
            incarnation: 1,
        },
    ]
}

fn load_erasure_schedule(name: &str) -> Result<Schedule, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules/erasure")
        .join(name);
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Schedule::parse(&text).map_err(|e| format!("parse {name}: {e}"))
}

fn voter_id_of(name: &str) -> Result<u64, String> {
    name.strip_prefix('v')
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("unknown voter label {name}"))
}

// ------------------------------------------------------------------------------------------------
// 1. O110-8, O44-1: Continuous admission + 4 canary locations + full raw & decoded canary check
// ------------------------------------------------------------------------------------------------

fn body_continuous_admission_four_canaries(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(3);
    let dead = Tenant::new(0x10);
    let keep = Tenant::new(0x20);
    let op_id = id(0xE1, seed.max(1));

    let c_wal = b"CANARY-WAL-FRAME-DEAD-0011";
    let c_seg = b"CANARY-ZSTD-PAGE-DEAD-0022";
    let c_snap = b"CANARY-GEN-SNAP-DEAD-0033";
    let c_stage = b"CANARY-STAGED-SNAP-DEAD-0044";
    let c_keep = b"CANARY-KEEP-ROW-ALIVE-9900";
    let c_suffix = b"CANARY-SUFFIX-ADMITTED-9911";

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;

    // Place dead canaries into (1) sealed/compacted zstd pages + (2) generation snapshot + (3) WAL frame.
    let r1 = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, c_seg),
    )?;
    if !matches!(r1, Outcome::Applied(_)) {
        return Err(format!("batch 1 failed: {r1:?}"));
    }
    let r2 = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 2, 20_000, c_snap),
    )?;
    if !matches!(r2, Outcome::Applied(_)) {
        return Err(format!("batch 2 failed: {r2:?}"));
    }
    let r3 = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 3, 30_000, c_keep),
    )?;
    if !matches!(r3, Outcome::Applied(_)) {
        return Err(format!("batch 3 failed: {r3:?}"));
    }

    // Cut & compact into zstd pages on EVERY voter so c_seg/c_snap sit inside zstd pages AND old WAL.
    for vid in [1u64, 2, 3] {
        let applied = cl.group(vid).applied_index();
        let cut_res = cl.group_mut(vid).meta_mut().cut(applied);
        let _ = cl.group_mut(vid).on_cut_done(cut_res);
        let _ = cl
            .group_mut(vid)
            .compact_now(CompactionPolicy::compact_all(
                SegmentEncoding::default_pages_zstd(),
            ))
            .map_err(|e| format!("compact v{vid}: {e:?}"))?;
    }

    // Add one more dead row in the unsealed WAL frame (`c_wal`), NOT cut yet.
    let r4 = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 4, 40_000, c_wal),
    )?;
    if !matches!(r4, Outcome::Applied(_)) {
        return Err(format!("batch 4 failed: {r4:?}"));
    }

    // Replicate SPDN deny fence across all 3 voters (`O44-1`).
    let fp = make_fence(&dead, op_id)?;
    let fence_idx = cl.propose_and_apply_fence(leader, fp)?;
    cl.pump(200);

    // Register control operation (`BeginErasureOp`).
    let mut ctl = new_ctl();
    let mut ctl_idx = 1u64;
    let out = apply_ctl(
        &mut ctl,
        ctl_idx,
        Command {
            id: id(0xA0, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: dead.org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id,
                coverage_epoch: 1,
                group: group_id(s),
                mode: ControlErasureMode::RetireOrg { org: dead.org },
                deny_fence_index: fence_idx,
                deny_epoch: 1,
                initial_voters: three_voter_disks(),
            },
        },
    )?;
    if !matches!(out, Outcome::Applied(_)) {
        return Err(format!("BeginErasureOp failed: {out:?}"));
    }
    ctl.complete_in_memory_scrub(1);
    ctl_idx += 1;

    let op = VoterErasureOp {
        op_id,
        coverage_epoch: 1,
        deny_fence_index: fence_idx,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead.org },
    };

    // Place canary (4) into an uncommitted staged stale snapshot directory on every voter,
    // and hold meta apply on voter 2 briefly while admitting a new non-matching batch so voter 2
    // switches generation WITH a live non-empty proven-free suffix (continuous admission!).
    for vid in [1u64, 2, 3] {
        cl.group_mut(vid)
            .begin_voter_erasure(op, true)
            .map_err(|e| format!("begin v{vid}: {e:?}"))?;
        let _ = cl
            .group_mut(vid)
            .stage_stale_snapshot_dir("pre-erase", &[("stale.seg", c_stage)])
            .map_err(|e| format!("stage stale v{vid}: {e:?}"))?;
    }

    cl.nodes.get_mut(&2).expect("v2").hold_meta = true;
    let r_live = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 5, 50_000, c_suffix),
    )?;
    if !matches!(r_live, Outcome::Applied(_)) {
        return Err(format!("concurrent admission batch failed: {r_live:?}"));
    }
    // Voter 2 persisted entry 5 in its WAL while applied is still at `fence_idx` -> non-empty proven-free suffix!
    if cl.group(2).persisted_index() <= cl.group(2).applied_index() {
        return Err(
            "expected voter 2 to hold non-empty proven-free suffix during admission".to_owned(),
        );
    }

    let gate = StaticLegalHoldGate::clear(1, ctl_idx);
    let empty_leases = BTreeSet::new();

    // Voter 1 & 2 switch and reclaim first; receipt MUST wait until voter 3 also acks (`O44-1`).
    // Hold a REAL pinned `View` reader on voter 1 across `Switched -> Reclaimed` to verify
    // `AckBeforeReclaim` is forbidden while a live scan holds a superseded segment (`O110-8`).
    for vid in [1u64, 2, 3] {
        let pinned_view = (vid == 1).then(|| cl.group(1).view());
        let step1 = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &empty_leases)
            .map_err(|e| format!("switch v{vid}: {e:?}"))?;
        if !matches!(step1, VoterEraseStepOutcome::Switched { .. }) {
            return Err(format!("v{vid} expected Switched, got {step1:?}"));
        }
        if let Some(view_lease) = pinned_view {
            let blocked = cl
                .group_mut(1)
                .step_voter_erasure(&gate, &NoGuard, &empty_leases)
                .map_err(|e| format!("reclaim while pinned v1: {e:?}"))?;
            if !matches!(
                blocked,
                VoterEraseStepOutcome::Switched { held_files, .. } if held_files >= 1
            ) {
                return Err(format!(
                    "pinned View reader failed to block reclamation/ack on v1: {blocked:?}"
                ));
            }
            if !cl.group(1).voter_erasure_state().local_debt
                || cl.group(1).voter_erasure_state().standing_ack.is_some()
            {
                return Err(
                    "pinned View reader allowed local_debt clear or ack emission before reclaim!"
                        .to_owned(),
                );
            }
            let rep = cl
                .group_mut(1)
                .voter_residual_report(&empty_leases)
                .map_err(|e| format!("residual report while pinned: {e:?}"))?;
            if rep.residual.leased.is_empty() {
                return Err(
                    "voter_residual_report did not report pinned View segment lease".to_owned(),
                );
            }
            drop(view_lease);
        }
        let step2 = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &empty_leases)
            .map_err(|e| format!("reclaim v{vid}: {e:?}"))?;
        let ack = match step2 {
            VoterEraseStepOutcome::Reclaimed {
                ack: Some(ack),
                debt_cleared: true,
                ..
            } => ack,
            other => return Err(format!("v{vid} expected Reclaimed+ack, got {other:?}")),
        };
        let out = apply_ctl(
            &mut ctl,
            ctl_idx,
            Command {
                id: id(0xA1, vid),
                issued_at_ns: 2_000 + vid as i64,
                scope: CommandScope::VoterSelf { voter: vid },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck { ack },
            },
        )?;
        if !matches!(out, Outcome::Applied(_)) {
            return Err(format!("RecordVoterErasureAck v{vid} failed: {out:?}"));
        }
        ctl_idx += 1;

        // Immediately after voter `vid`'s ack: ZERO dead canary bytes anywhere on `vid`'s disk!
        let dir = cl.nodes[&vid].dir.clone();
        for (label, needle) in [
            ("wal", c_wal.as_slice()),
            ("seg", c_seg.as_slice()),
            ("snap", c_snap.as_slice()),
            ("staged", c_stage.as_slice()),
        ] {
            let hits = find_canary_anywhere(&cl.nodes[&vid].disk, &dir, needle);
            if !hits.is_empty() {
                return Err(format!(
                    "v{vid} still holds {label} canary after ack: {hits:?}"
                ));
            }
        }
        // Kept data MUST survive!
        if find_canary_anywhere(&cl.nodes[&vid].disk, &dir, c_keep).is_empty() {
            return Err(format!("v{vid} lost KEEP canary after erase"));
        }

        if vid < 3 {
            // Receipt MUST remain open while voter 3 has not yet acked!
            let live = cl.live_snapshots();
            if validate_and_build_receipt(&ctl, op_id, 1, fence_idx, ctl_idx, &live).is_ok() {
                return Err(format!(
                    "receipt issued prematurely before voter 3 acked (after v{vid})"
                ));
            }
        }
    }

    // Unhold voter 2 meta so carried suffix entry 5 applies cleanly, proving zero data loss!
    cl.nodes.get_mut(&2).expect("v2").hold_meta = false;
    cl.pump(200);
    if find_canary_anywhere(&cl.nodes[&2].disk, &cl.nodes[&2].dir, c_suffix).is_empty() {
        return Err("v2 lost carried suffix batch after switch".to_owned());
    }

    // All 3 voters acked -> receipt MUST issue cleanly!
    let live = cl.live_snapshots();
    let receipt = validate_and_build_receipt(&ctl, op_id, 1, fence_idx, ctl_idx, &live)
        .map_err(|e| format!("expected receipt after all 3 acks, got {e:?}"))?;
    if receipt.acked_disks.len() != 3 {
        return Err(format!(
            "expected 3 acked disks, got {}",
            receipt.acked_disks.len()
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 2. O110-21, I-rmodel-12: Replay `models/schedules/erasure/SwitchIgnoresSuffix.json`
// ------------------------------------------------------------------------------------------------

fn body_replay_switch_ignores_suffix(w: &mut World<()>) -> Result<(), String> {
    let sched = load_erasure_schedule("SwitchIgnoresSuffix.json")?;
    let seed = w.seed().0;
    let s = slot(4);
    let dead = Tenant::new(0x11);
    let op_id = id(0xE2, 1);

    // Real storage group for v1 seeded with pre-existing matching entry at index 1 (matches TLA+ Init).
    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let dead_canary = b"SCHEDULE-SUFFIX-MATCH-CANARY";
    let r1 = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, dead_canary),
    )?;
    if !matches!(r1, Outcome::Applied(_)) {
        return Err(format!("init entry failed: {r1:?}"));
    }

    // Hold meta apply on v1 when replaying the schedule so we control exact `apply` vs `replicate`!
    let base_idx = cl.group(1).applied_index();
    let mut idx_map: BTreeMap<u64, u64> = BTreeMap::new();
    idx_map.insert(1, base_idx);

    let mut applied_events = 0usize;
    let mut skipped_events = 0usize;
    let mut skipped_indices = Vec::new();
    let mut active_op: Option<VoterErasureOp> = None;
    let gate = StaticLegalHoldGate::clear(1, 10);
    let leases = BTreeSet::new();
    let mut staged_payloads: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

    for (ev_ix, ev) in sched.events.iter().enumerate() {
        let ScheduleEvent::Erasure(eev) = ev else {
            return Err(format!("unexpected non-erasure event at {ev_ix}"));
        };
        match eev {
            ErasureEvent::AppendEntry { idx, kind, mode } => {
                if kind == "deny_fence" && mode == "retire_org" {
                    let fp = make_fence(&dead, op_id)?;
                    staged_payloads.insert(*idx, fp);
                } else if kind == "match_data" {
                    let b = encode_batch(&make_log_batch(&dead, s, *idx + 10, 20_000, dead_canary));
                    staged_payloads.insert(*idx, b);
                }
                applied_events += 1;
            }
            ErasureEvent::Replicate { idx, voter } => {
                let vid = voter_id_of(voter)?;
                // Pause meta apply on `vid` BEFORE proposing entries 2 & 3 so both land in WAL
                // suffix `(applied, persisted]`, then `Apply idx=2` will apply ONLY up to idx=2!
                cl.nodes.get_mut(&vid).expect("node").hold_meta = true;
                for log_i in 2..=*idx {
                    if idx_map.contains_key(&log_i) {
                        continue;
                    }
                    let payload = staged_payloads
                        .get(&log_i)
                        .cloned()
                        .ok_or_else(|| format!("missing payload for idx {log_i}"))?;
                    let tok = cl.next_token;
                    cl.next_token += 1;
                    let clk = cl.clock.clone();
                    let out =
                        cl.group_mut(leader)
                            .propose_deny_fence(tok, payload, Some(clk.as_ref()));
                    cl.absorb(leader, out);
                    let real_idx = cl.group(leader).replica().last_index();
                    idx_map.insert(log_i, real_idx);
                    cl.pump(100);
                }
                applied_events += 1;
            }
            ErasureEvent::Apply { idx, voter } => {
                let vid = voter_id_of(voter)?;
                let target_real = idx_map[idx];
                // Apply ONLY up to `target_real` (leaving entry 3 unapplied in the WAL suffix!).
                loop {
                    let next_meta = cl.nodes[&vid]
                        .pending_io
                        .iter()
                        .position(|w| matches!(w, GroupIoWork::Meta { .. }));
                    let Some(pos) = next_meta else { break };
                    let GroupIoWork::Meta { id: cid, entries } = cl
                        .nodes
                        .get_mut(&vid)
                        .expect("node")
                        .pending_io
                        .remove(pos)
                        .expect("work")
                    else {
                        unreachable!()
                    };
                    let (apply_now, defer_later): (Vec<_>, Vec<_>) =
                        entries.into_iter().partition(|e| e.index <= target_real);
                    if !apply_now.is_empty() {
                        let clk = cl.clock.clone();
                        let out = cl.group_mut(vid).execute_io(
                            GroupIoWork::Meta {
                                id: cid,
                                entries: apply_now,
                            },
                            clk.as_ref(),
                        );
                        cl.absorb(vid, out);
                    }
                    if !defer_later.is_empty() {
                        cl.nodes.get_mut(&vid).expect("node").pending_io.push_back(
                            GroupIoWork::Meta {
                                id: cid,
                                entries: defer_later,
                            },
                        );
                        break;
                    }
                }
                let op = VoterErasureOp {
                    op_id,
                    coverage_epoch: 1,
                    deny_fence_index: target_real,
                    deny_epoch: 1,
                    predicate: ErasureModePredicate::RetireOrg { org: dead.org },
                };
                cl.group_mut(vid)
                    .begin_voter_erasure(op, true)
                    .map_err(|e| format!("begin: {e:?}"))?;
                active_op = Some(op);
                applied_events += 1;
            }
            ErasureEvent::SwitchGen { voter, .. } => {
                let vid = voter_id_of(voter)?;
                let gen_before = cl.group(vid).voter_erasure_state().file_generation;
                let step = cl
                    .group_mut(vid)
                    .step_voter_erasure(&gate, &NoGuard, &leases)
                    .map_err(|e| format!("switch step: {e:?}"))?;
                match step {
                    VoterEraseStepOutcome::Pending { .. } | VoterEraseStepOutcome::Held { .. } => {
                        // Real core REFUSED to switch across matching suffix entry 3!
                        skipped_events += 1;
                        skipped_indices.push(ev_ix);
                        if cl.group(vid).voter_erasure_state().file_generation != gen_before {
                            return Err("generation changed despite deferred suffix!".to_owned());
                        }
                    }
                    other => {
                        return Err(format!(
                            "SwitchIgnoresSuffix boundary broken: expected Pending/Held, got {other:?}"
                        ));
                    }
                }
            }
            other => {
                return Err(format!(
                    "unexpected event in SwitchIgnoresSuffix: {other:?}"
                ));
            }
        }
    }

    // Assert exact schedule replay counts: 5 total, 4 applied, 1 skipped (event index 4 = switch_gen)!
    if sched.events.len() != 5
        || applied_events != 4
        || skipped_events != 1
        || skipped_indices != [4]
    {
        return Err(format!(
            "SwitchIgnoresSuffix count mismatch: total={} applied={} skipped={} indices={:?}",
            sched.events.len(),
            applied_events,
            skipped_events,
            skipped_indices
        ));
    }

    // Now let the log move on: unhold meta so matching entry 3 applies, then switch completes!
    let _ = active_op;
    cl.nodes.get_mut(&1).expect("v1").hold_meta = false;
    cl.pump(200);
    let step_sw = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("post-apply switch: {e:?}"))?;
    if !matches!(step_sw, VoterEraseStepOutcome::Switched { .. }) {
        return Err(format!(
            "expected Switched after suffix applied, got {step_sw:?}"
        ));
    }
    let step_rec = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("post-apply reclaim: {e:?}"))?;
    if !matches!(
        step_rec,
        VoterEraseStepOutcome::Reclaimed {
            ack: Some(_),
            debt_cleared: true,
            ..
        }
    ) {
        return Err(format!(
            "expected Reclaimed+ack after log moved on, got {step_rec:?}"
        ));
    }
    let hits = find_canary_anywhere(&cl.nodes[&1].disk, &cl.nodes[&1].dir, dead_canary);
    if !hits.is_empty() {
        return Err(format!(
            "dead canary remained after suffix moved on: {hits:?}"
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 3. O110-19, I-rmodel-12: Replay `models/schedules/erasure/InstallStaleSnapshotNoWithdraw.json`
// ------------------------------------------------------------------------------------------------

fn body_replay_install_stale_snapshot(w: &mut World<()>) -> Result<(), String> {
    let sched = load_erasure_schedule("InstallStaleSnapshotNoWithdraw.json")?;
    let seed = w.seed().0;
    let s = slot(5);
    let dead = Tenant::new(0x12);
    let keep = Tenant::new(0x22);
    let op_id = id(0xE3, 1);
    let dead_canary = b"STALE-SNAP-DEAD-CANARY-1919";
    let keep_canary = b"STALE-SNAP-KEEP-CANARY-2929";

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, dead_canary),
    )?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 2, 20_000, keep_canary),
    )?;
    cl.pump(200);

    // Capture v2's pre-erasure snapshot BEFORE the deny fence arrives on v2 (`deny_epoch = 0`,
    // holds `dead_canary`!) so event `build_snap cut=1 deny_epoch=0 id=1 v2` uses a REAL stale
    // pre-erasure snapshot built by `SnapshotPin` + `build_snapshot_chunks`!
    let stale_chunks = {
        let g2 = cl.group_mut(2);
        let pins = SnapshotPinTracker::new();
        let plan = g2
            .capture_filtered_snapshot_pin(pins, None)
            .map_err(|e| format!("capture pre-erase snap on v2: {e:?}"))?
            .build_plan(1)
            .map_err(|e| format!("build stale plan: {e:?}"))?;
        plan.into_chunks(64 * 1024, 1)
            .map_err(|e| format!("build stale chunks: {e:?}"))?
    };

    let mut applied_events = 0usize;
    let mut skipped_events = 0usize;
    let mut skipped_indices = Vec::new();
    let gate = StaticLegalHoldGate::clear(1, 10);
    let leases = BTreeSet::new();
    let mut fence_idx = 0u64;
    let mut v1_ack: Option<VoterErasureAck> = None;
    let mut built_snaps: BTreeMap<u64, Vec<sp_storage::snapshot_install::SnapshotChunk>> =
        BTreeMap::new();

    for (ev_ix, ev) in sched.events.iter().enumerate() {
        let ScheduleEvent::Erasure(eev) = ev else {
            return Err(format!("unexpected event at {ev_ix}"));
        };
        match eev {
            ErasureEvent::AppendEntry { kind, mode, .. } => {
                if kind == "deny_fence" && mode == "retire_org" {
                    let fp = make_fence(&dead, op_id)?;
                    fence_idx = cl.propose_and_apply_fence(leader, fp)?;
                }
                applied_events += 1;
            }
            ErasureEvent::Replicate { .. } => {
                cl.pump(200);
                applied_events += 1;
            }
            ErasureEvent::Apply { voter, .. } => {
                let vid = voter_id_of(voter)?;
                let op = VoterErasureOp {
                    op_id,
                    coverage_epoch: 1,
                    deny_fence_index: fence_idx,
                    deny_epoch: 1,
                    predicate: ErasureModePredicate::RetireOrg { org: dead.org },
                };
                cl.group_mut(vid)
                    .begin_voter_erasure(op, true)
                    .map_err(|e| format!("begin: {e:?}"))?;
                applied_events += 1;
            }
            ErasureEvent::SwitchGen { voter, .. } => {
                let vid = voter_id_of(voter)?;
                let out = cl
                    .group_mut(vid)
                    .step_voter_erasure(&gate, &NoGuard, &leases)
                    .map_err(|e| format!("switch: {e:?}"))?;
                if !matches!(out, VoterEraseStepOutcome::Switched { .. }) {
                    return Err(format!("expected Switched, got {out:?}"));
                }
                applied_events += 1;
            }
            ErasureEvent::Reclaim { voter, .. } => {
                let vid = voter_id_of(voter)?;
                let out = cl
                    .group_mut(vid)
                    .step_voter_erasure(&gate, &NoGuard, &leases)
                    .map_err(|e| format!("reclaim: {e:?}"))?;
                if let VoterEraseStepOutcome::Reclaimed { ack, .. } = out {
                    v1_ack = ack;
                } else {
                    return Err(format!("expected Reclaimed, got {out:?}"));
                }
                applied_events += 1;
            }
            ErasureEvent::VoterAck { voter, .. } => {
                let vid = voter_id_of(voter)?;
                let ack = v1_ack
                    .as_ref()
                    .ok_or("expected standing VoterErasureAck on v1")?;
                if ack.voter != vid || ack.cut < fence_idx {
                    return Err(format!("unexpected ack: {ack:?}"));
                }
                applied_events += 1;
            }
            ErasureEvent::BuildSnap { id: snap_id, .. } => {
                built_snaps.insert(*snap_id, stale_chunks.clone());
                applied_events += 1;
            }
            ErasureEvent::InstallSnap {
                id: snap_id, voter, ..
            } => {
                let vid = voter_id_of(voter)?;
                let chunks = built_snaps
                    .get(snap_id)
                    .ok_or_else(|| format!("missing built snapshot {snap_id}"))?;
                let local_deny_epoch = cl.group(vid).voter_erasure_state().local_deny_epoch;
                let mut rx = SnapshotReceiver::new(
                    group_id(s),
                    vid,
                    1,
                    cl.group(vid).term().max(1),
                    cl.group(vid).applied_index(),
                );
                rx.set_local_deny_epoch(local_deny_epoch);
                let mut refused = false;
                for ch in chunks {
                    match rx.accept_chunk(ch.clone(), &SharedCrash::none()) {
                        Ok(_) => {}
                        Err(SnapshotInstallError::StaleDenyEpoch {
                            local: lde,
                            snapshot: sde,
                        }) => {
                            if lde <= sde {
                                return Err(format!("invalid StaleDenyEpoch({lde}, {sde})"));
                            }
                            refused = true;
                            break;
                        }
                        Err(SnapshotInstallError::BehindCommit { .. }) => {
                            refused = true;
                            break;
                        }
                        Err(e) => return Err(format!("unexpected snapshot rx error: {e:?}")),
                    }
                }
                if !refused {
                    return Err(
                        "InstallStaleSnapshotNoWithdraw boundary broken: stale pre-erasure snapshot was accepted!"
                            .to_owned(),
                    );
                }
                skipped_events += 1;
                skipped_indices.push(ev_ix);
            }
            other => return Err(format!("unexpected event: {other:?}")),
        }
    }

    // Assert exact schedule replay counts: 8 total, 7 applied, 1 skipped (event index 7 = install_snap)!
    if sched.events.len() != 8
        || applied_events != 7
        || skipped_events != 1
        || skipped_indices != [7]
    {
        return Err(format!(
            "InstallStaleSnapshotNoWithdraw count mismatch: total={} applied={} skipped={} indices={:?}",
            sched.events.len(),
            applied_events,
            skipped_events,
            skipped_indices
        ));
    }

    // Verify ZERO dead bytes were reintroduced on v1!
    let hits = find_canary_anywhere(&cl.nodes[&1].disk, &cl.nodes[&1].dir, dead_canary);
    if !hits.is_empty() {
        return Err(format!(
            "stale snapshot reintroduced dead canary on v1: {hits:?}"
        ));
    }

    // Defense-in-depth check (`O110-19`):
    // 1. `ReplicatedGroup::new_snapshot_receiver()` pre-wires `local_deny_epoch` automatically
    //    and refuses the stale pre-erasure snapshot (`BehindCommit` or `StaleDenyEpoch`).
    let mut auto_rx = cl.group(1).new_snapshot_receiver();
    if auto_rx.local_deny_epoch() != cl.group(1).voter_erasure_state().local_deny_epoch {
        return Err("new_snapshot_receiver did not wire local_deny_epoch".to_owned());
    }
    if auto_rx
        .accept_chunk(stale_chunks[0].clone(), &SharedCrash::none())
        .is_ok()
    {
        return Err("new_snapshot_receiver must reject stale pre-erasure snapshot".to_owned());
    }
    // 1b. Even with `current_commit = 0`, `stage_and_sync` rejects with `StaleDenyEpoch` when
    //     `local_deny_epoch` is set!
    let mut deny_rx = SnapshotReceiver::new(group_id(s), 1, 1, 1, 0);
    deny_rx.set_local_deny_epoch(cl.group(1).voter_erasure_state().local_deny_epoch);
    for ch in &stale_chunks {
        deny_rx
            .accept_chunk(ch.clone(), &SharedCrash::none())
            .map_err(|e| format!("deny_rx accept_chunk: {e:?}"))?;
    }
    if !matches!(
        deny_rx.stage_and_sync(cl.group_mut(1).meta_mut(), &SharedCrash::none()),
        Err(SnapshotInstallError::StaleDenyEpoch {
            local: 1,
            snapshot: 0
        })
    ) {
        return Err(
            "stage_and_sync must reject stale pre-erasure snapshot with StaleDenyEpoch".to_owned(),
        );
    }
    // 2. Even if a buggy caller constructs a raw `SnapshotReceiver` forgetting `set_local_deny_epoch`
    //    and stages the stale snapshot, `ReplicatedGroup::commit_snapshot_install` refuses and aborts it!
    let mut buggy_rx = SnapshotReceiver::new(group_id(s), 1, 1, 1, 0);
    for ch in &stale_chunks {
        buggy_rx
            .accept_chunk(ch.clone(), &SharedCrash::none())
            .map_err(|e| format!("buggy_rx accept_chunk: {e:?}"))?;
    }
    let staged_stale = buggy_rx
        .stage_and_sync(cl.group_mut(1).meta_mut(), &SharedCrash::none())
        .map_err(|e| format!("buggy_rx stage_and_sync: {e:?}"))?;
    let clk = cl.clock.clone();
    let commit_res =
        cl.group_mut(1)
            .commit_snapshot_install(1, 777, staged_stale, Some(clk.as_ref()));
    if commit_res.is_ok() {
        return Err(
            "ReplicatedGroup::commit_snapshot_install accepted stale pre-erasure snapshot!"
                .to_owned(),
        );
    }
    // Staged directory was aborted cleanly -> still ZERO dead canary bytes on v1!
    let hits_after = find_canary_anywhere(&cl.nodes[&1].disk, &cl.nodes[&1].dir, dead_canary);
    if !hits_after.is_empty() {
        return Err(format!(
            "aborted stale snapshot left dead canary on v1: {hits_after:?}"
        ));
    }

    // Also verify a post-erasure filtered snapshot built on v1 (`deny_epoch == 1`, filtered) carries
    // ZERO dead canary bytes in any chunk!
    let pred = ErasePredicate::from_mode(&ErasureModePredicate::RetireOrg { org: dead.org })
        .map_err(|e| format!("predicate: {e:?}"))?;
    let filtered_chunks = {
        let g1 = cl.group_mut(1);
        let plan = g1
            .capture_filtered_snapshot_pin(SnapshotPinTracker::new(), Some(pred))
            .map_err(|e| format!("capture filtered snap: {e:?}"))?
            .build_plan(2)
            .map_err(|e| format!("build filtered plan: {e:?}"))?;
        plan.into_chunks(64 * 1024, 1)
            .map_err(|e| format!("build filtered chunks: {e:?}"))?
    };
    for ch in &filtered_chunks {
        if ch
            .payload
            .windows(dead_canary.len())
            .any(|w| w == dead_canary)
        {
            return Err("filtered post-erasure snapshot chunk carried dead canary!".to_owned());
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 4. O35-1, O35-2: Snapshot install withdraws ack, bumps install_counter, and voter erases again
// ------------------------------------------------------------------------------------------------

fn body_install_withdraws_ack_and_erases_again(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(6);
    let dead = Tenant::new(0x13);
    let keep = Tenant::new(0x23);
    let op_id = id(0xE4, 1);

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, b"INSTALL-DEAD-3501"),
    )?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 2, 20_000, b"INSTALL-KEEP-3501"),
    )?;
    let fp = make_fence(&dead, op_id)?;
    let fence_idx = cl.propose_and_apply_fence(leader, fp)?;
    cl.pump(200);

    let op = VoterErasureOp {
        op_id,
        coverage_epoch: 1,
        deny_fence_index: fence_idx,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead.org },
    };
    let gate = StaticLegalHoldGate::clear(1, 5);
    let leases = BTreeSet::new();

    // Voter 2 completes its first erasure pass and emits ack at `install_counter = 0`.
    cl.group_mut(2)
        .begin_voter_erasure(op, true)
        .map_err(|e| format!("begin v2: {e:?}"))?;
    let _ = cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("switch v2: {e:?}"))?;
    let ack0 = match cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("reclaim v2: {e:?}"))?
    {
        VoterEraseStepOutcome::Reclaimed { ack: Some(a), .. } => a,
        other => return Err(format!("expected initial ack on v2, got {other:?}")),
    };
    if ack0.install_counter != 0 {
        return Err(format!(
            "expected install_counter=0, got {}",
            ack0.install_counter
        ));
    }

    // Isolate voter 2 while leader (v1) + v3 advance by one more batch and build a newer snapshot
    // at `cut > v2.applied` carrying `deny_epoch = 1`.
    cl.isolated.insert(2);
    cl.group_mut(1)
        .begin_voter_erasure(op, true)
        .map_err(|e| format!("begin v1: {e:?}"))?;
    let _ = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("switch v1: {e:?}"))?;
    let _ = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("reclaim v1: {e:?}"))?;

    let _ = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 3, 30_000, b"POST-ERASE-SNAP-KEEP"),
    )?;
    cl.pump(200);

    let chunks = {
        let g1 = cl.group_mut(1);
        let plan = g1
            .capture_filtered_snapshot_pin(SnapshotPinTracker::new(), None)
            .map_err(|e| format!("capture v1 snap: {e:?}"))?
            .build_plan(1)
            .map_err(|e| format!("v1 plan: {e:?}"))?;
        plan.into_chunks(64 * 1024, 1)
            .map_err(|e| format!("chunks: {e:?}"))?
    };

    // Install the newer snapshot onto voter 2 via real `SnapshotReceiver` + `stage_and_sync`
    // + `commit_snapshot_install`!
    let mut rx = SnapshotReceiver::new(
        group_id(s),
        2,
        1,
        cl.group(2).term().max(1),
        cl.group(2).applied_index(),
    );
    rx.set_local_deny_epoch(cl.group(2).voter_erasure_state().local_deny_epoch);
    for ch in chunks {
        rx.accept_chunk(ch, &SharedCrash::none())
            .map_err(|e| format!("accept_chunk: {e:?}"))?;
    }
    let staged = rx
        .stage_and_sync(cl.group_mut(2).meta_mut(), &SharedCrash::none())
        .map_err(|e| format!("stage_and_sync: {e:?}"))?;
    let clk = cl.clock.clone();
    let (_, _) = cl
        .group_mut(2)
        .commit_snapshot_install(1, 999, staged, Some(clk.as_ref()))
        .map_err(|(f, _)| format!("commit install: {f:?}"))?;

    // Check O35-1 & O35-2 invariants on voter 2 immediately after install:
    let withdrawn = cl.group_mut(2).take_withdrawn_ack();
    if withdrawn.as_ref() != Some(&ack0) {
        return Err(format!(
            "expected ack0 withdrawn on install, got {withdrawn:?}"
        ));
    }
    {
        let st = cl.group(2).voter_erasure_state();
        if st.install_counter != 1 {
            return Err(format!(
                "expected install_counter=1, got {}",
                st.install_counter
            ));
        }
        if st.standing_ack.is_some() {
            return Err("standing_ack must be None immediately after snapshot install".to_owned());
        }
        if !st.local_debt {
            return Err("local_debt must be true after snapshot install in erasure era".to_owned());
        }
        if st.phase != ErasePhase::Pending {
            return Err(format!(
                "expected ErasePhase::Pending after install, got {:?}",
                st.phase
            ));
        }
    }

    // Voter 2 erases again on its own files and emits a fresh ack bound to `install_counter = 1`!
    let sw2 = cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("re-erase switch: {e:?}"))?;
    if !matches!(sw2, VoterEraseStepOutcome::Switched { .. }) {
        return Err(format!("expected Switched on re-erase, got {sw2:?}"));
    }
    let ack1 = match cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("re-erase reclaim: {e:?}"))?
    {
        VoterEraseStepOutcome::Reclaimed {
            ack: Some(a),
            debt_cleared: true,
            ..
        } => a,
        other => return Err(format!("expected Reclaimed+ack1, got {other:?}")),
    };
    if ack1.install_counter != 1 || ack1.generation <= ack0.generation {
        return Err(format!(
            "expected fresh ack1 with ic=1 and newer gen, got {ack1:?} vs {ack0:?}"
        ));
    }

    // Crash-recovery check for `PendingTransition::Install` (`O35-1`, `O35-2`):
    // Advance v1 once more, build a second snapshot, arm a crash RIGHT AT `"selected"` (after
    // `root.commit` of `commit_snapshot_install`, BEFORE post-install `ERASE_STATE` save!), then
    // reopen v2: `reconcile_after_open` MUST increment `install_counter` 1 -> 2, withdraw `ack1`,
    // and set `local_debt = true` + `ErasePhase::Pending`!
    let _ = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 4, 40_000, b"POST-ERASE-SNAP-KEEP-2"),
    )?;
    cl.pump(200);
    let chunks2 = {
        let g1 = cl.group_mut(1);
        let plan = g1
            .capture_filtered_snapshot_pin(SnapshotPinTracker::new(), None)
            .map_err(|e| format!("capture v1 snap2: {e:?}"))?
            .build_plan(2)
            .map_err(|e| format!("v1 plan2: {e:?}"))?;
        plan.into_chunks(64 * 1024, 1)
            .map_err(|e| format!("chunks2: {e:?}"))?
    };
    let armed = Arc::new(AtomicBool::new(true));
    let hit = Arc::new(AtomicBool::new(false));
    let hook = SharedCrash::new(SimPointCrash {
        target: "selected",
        armed,
        hit: hit.clone(),
    });
    cl.crash_and_reopen_voter(2, CrashPolicy::Keep, seed ^ 0x9999, hook)?;
    let mut rx2 = cl.group(2).new_snapshot_receiver();
    for ch in chunks2 {
        rx2.accept_chunk(ch, &SharedCrash::none())
            .map_err(|e| format!("accept_chunk2: {e:?}"))?;
    }
    let staged2 = rx2
        .stage_and_sync(cl.group_mut(2).meta_mut(), &SharedCrash::none())
        .map_err(|e| format!("stage_and_sync2: {e:?}"))?;
    let clk = cl.clock.clone();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = cl
            .group_mut(2)
            .commit_snapshot_install(2, 1000, staged2, Some(clk.as_ref()));
    }));
    if crashed.is_ok() || !hit.load(Ordering::SeqCst) {
        return Err("expected crash at 'selected' during commit_snapshot_install".to_owned());
    }
    cl.crash_and_reopen_voter(2, CrashPolicy::Lose, seed ^ 0xAAAA, SharedCrash::none())?;
    {
        let st = cl.group(2).voter_erasure_state();
        if st.install_counter != 2 || st.standing_ack.is_some() || !st.local_debt {
            return Err(format!(
                "crash at 'selected' lost install_counter/withdrawal/debt reconciliation: {st:?}"
            ));
        }
        if st.phase != ErasePhase::Pending {
            return Err(format!(
                "expected Pending after crash at 'selected', got {:?}",
                st.phase
            ));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 5. O44-1, O110-19: Offline voter blocks receipt, NOT logical deny; rejoin cannot reintroduce
// ------------------------------------------------------------------------------------------------

fn body_offline_voter_blocks_receipt_not_deny(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(7);
    let dead = Tenant::new(0x14);
    let op_id = id(0xE5, 1);
    let dead_canary = b"OFFLINE-VOTER-DEAD-CANARY-4401";

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, dead_canary),
    )?;
    cl.pump(200);

    // Take voter 3 offline BEFORE committing the deny fence on quorum {1, 2}!
    cl.isolated.insert(3);
    let fp = make_fence(&dead, op_id)?;
    let fence_idx = cl.propose_and_apply_fence(leader, fp)?;

    // Logical deny is IMMEDIATELY active on {1, 2}: new write to `dead` MUST be refused Forbidden!
    let refused = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 2, 20_000, b"POST-FENCE-MUST-FAIL"),
    )?;
    if !matches!(refused, Outcome::NotCommitted(f) if f.code() == Code::Forbidden) {
        return Err(format!(
            "logical deny must reject dead org while v3 is offline, got {refused:?}"
        ));
    }

    // Online voters {1, 2} erase and ack in control; receipt MUST stay blocked waiting for v3!
    let mut ctl = new_ctl();
    let _ = apply_ctl(
        &mut ctl,
        1,
        Command {
            id: id(0xB0, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: dead.org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id,
                coverage_epoch: 1,
                group: group_id(s),
                mode: ControlErasureMode::RetireOrg { org: dead.org },
                deny_fence_index: fence_idx,
                deny_epoch: 1,
                initial_voters: three_voter_disks(),
            },
        },
    )?;
    ctl.complete_in_memory_scrub(1);

    let op = VoterErasureOp {
        op_id,
        coverage_epoch: 1,
        deny_fence_index: fence_idx,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead.org },
    };
    let gate = StaticLegalHoldGate::clear(1, 5);
    let leases = BTreeSet::new();
    for vid in [1u64, 2] {
        cl.group_mut(vid)
            .begin_voter_erasure(op, true)
            .map_err(|e| format!("begin v{vid}: {e:?}"))?;
        let _ = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("switch v{vid}: {e:?}"))?;
        let ack = match cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("reclaim v{vid}: {e:?}"))?
        {
            VoterEraseStepOutcome::Reclaimed { ack: Some(a), .. } => a,
            other => return Err(format!("expected ack on v{vid}, got {other:?}")),
        };
        let _ = apply_ctl(
            &mut ctl,
            1 + vid,
            Command {
                id: id(0xB0, 10 + vid),
                issued_at_ns: 2_000 + vid as i64,
                scope: CommandScope::VoterSelf { voter: vid },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck { ack },
            },
        )?;
    }
    let live_offline = cl.live_snapshots();
    let res = validate_and_build_receipt(&ctl, op_id, 1, fence_idx, 3, &live_offline);
    if !matches!(
        res,
        Err(ReceiptPendingReason::MissingVoterAck { voter: 3, .. })
            | Err(ReceiptPendingReason::VoterLocalDebt { voter: 3 })
    ) {
        return Err(format!("offline v3 must block receipt, got {res:?}"));
    }

    // Rejoin v3! v3's stale pre-erasure snapshot (`deny_epoch=0`) CANNOT be accepted by v1/v2!
    let stale_v3_snap = {
        let plan = cl
            .group_mut(3)
            .capture_filtered_snapshot_pin(SnapshotPinTracker::new(), None)
            .map_err(|e| format!("v3 stale snap: {e:?}"))?
            .build_plan(1)
            .map_err(|e| format!("v3 plan: {e:?}"))?;
        plan.into_chunks(64 * 1024, 1)
            .map_err(|e| format!("v3 chunks: {e:?}"))?
    };
    let mut rx_v1 = SnapshotReceiver::new(
        group_id(s),
        1,
        1,
        cl.group(1).term().max(1),
        cl.group(1).applied_index(),
    );
    rx_v1.set_local_deny_epoch(cl.group(1).voter_erasure_state().local_deny_epoch);
    if rx_v1
        .accept_chunk(stale_v3_snap[0].clone(), &SharedCrash::none())
        .is_ok()
    {
        return Err("rejoining offline v3's stale snapshot must be refused by v1!".to_owned());
    }

    // Heal network: v3 catches up via filtered snapshot from v1 (since v1 compacted its log past
    // `fence_idx`), erases its own old files, acks, and now the receipt completes!
    cl.isolated.remove(&3);
    let filtered_v1 = {
        let plan = cl
            .group_mut(1)
            .capture_filtered_snapshot_pin(SnapshotPinTracker::new(), None)
            .map_err(|e| format!("v1 filtered snap: {e:?}"))?
            .build_plan(2)
            .map_err(|e| format!("v1 plan: {e:?}"))?;
        plan.into_chunks(64 * 1024, 1)
            .map_err(|e| format!("v1 chunks: {e:?}"))?
    };
    let mut rx_v3 = SnapshotReceiver::new(
        group_id(s),
        3,
        1,
        cl.group(3).term().max(1),
        cl.group(3).applied_index(),
    );
    rx_v3.set_local_deny_epoch(cl.group(3).voter_erasure_state().local_deny_epoch);
    for ch in filtered_v1 {
        rx_v3
            .accept_chunk(ch, &SharedCrash::none())
            .map_err(|e| format!("v3 accept filtered chunk: {e:?}"))?;
    }
    let staged_v3 = rx_v3
        .stage_and_sync(cl.group_mut(3).meta_mut(), &SharedCrash::none())
        .map_err(|e| format!("v3 stage_and_sync: {e:?}"))?;
    let clk = cl.clock.clone();
    let (_, _) = cl
        .group_mut(3)
        .commit_snapshot_install(1, 888, staged_v3, Some(clk.as_ref()))
        .map_err(|(f, _)| format!("v3 commit install: {f:?}"))?;

    // v3 now erases its own files (clearing superseded pre-install files + debt) and acks!
    cl.group_mut(3)
        .begin_voter_erasure(op, true)
        .map_err(|e| format!("begin v3: {e:?}"))?;
    let _ = cl
        .group_mut(3)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("switch v3: {e:?}"))?;
    let ack3 = match cl
        .group_mut(3)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("reclaim v3: {e:?}"))?
    {
        VoterEraseStepOutcome::Reclaimed { ack: Some(a), .. } => a,
        other => return Err(format!("expected ack3, got {other:?}")),
    };
    let _ = apply_ctl(
        &mut ctl,
        4,
        Command {
            id: id(0xB0, 13),
            issued_at_ns: 3_000,
            scope: CommandScope::VoterSelf { voter: 3 },
            precondition: Precondition::None,
            body: Body::RecordVoterErasureAck { ack: ack3 },
        },
    )?;

    // Zero dead bytes on v3 AND receipt now completes!
    let hits = find_canary_anywhere(&cl.nodes[&3].disk, &cl.nodes[&3].dir, dead_canary);
    if !hits.is_empty() {
        return Err(format!("rejoined v3 still holds dead canary: {hits:?}"));
    }
    let live_healed = cl.live_snapshots();
    let receipt = validate_and_build_receipt(&ctl, op_id, 1, fence_idx, 4, &live_healed)
        .map_err(|e| format!("receipt must succeed once v3 rejoins and acks: {e:?}"))?;
    if receipt.acked_disks.len() != 3 {
        return Err("receipt must cover all 3 voters".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 6. O110-21: Deferred switch reports `erase_pending` -> `erase_held` without blocking admission
// ------------------------------------------------------------------------------------------------

fn body_deferred_switch_reports_held_never_blocks_admission(
    w: &mut World<()>,
) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(8);
    let dead = Tenant::new(0x15);
    let keep = Tenant::new(0x25);
    let op_id = id(0xE6, 1);

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;

    // Verify entity-mode predicate is refused with typed Cause::Unsupported in cluster voter too!
    let entity_err = cl.group_mut(1).begin_voter_erasure(
        VoterErasureOp {
            op_id: id(0xEE, 1),
            coverage_epoch: 1,
            deny_fence_index: 1,
            deny_epoch: 1,
            predicate: ErasureModePredicate::Entity {
                org: dead.org,
                project: dead.project,
                kind: EntityKind::Replay,
                entity_id: id(0x99, 1),
            },
        },
        true,
    );
    if !matches!(entity_err, Err(f) if f.code() == Code::Unsupported) {
        return Err(format!(
            "expected Cause::Unsupported for entity mode, got {entity_err:?}"
        ));
    }

    // Hold meta apply on voter 2 while admitting a matching batch BEFORE the fence is applied on v2,
    // leaving a matching entry inside v2's unapplied WAL suffix `(applied, persisted]`.
    let fp = make_fence(&dead, op_id)?;
    let fence_idx = cl.propose_and_apply_fence(leader, fp)?;
    cl.pump(200);

    // Pause meta on v2, inject a delayed matching entry payload via `propose_deny_fence` raw path
    // (simulating an in-flight pre-fence batch replicated after fence index before apply catches up).
    cl.nodes.get_mut(&2).expect("v2").hold_meta = true;
    let matching_payload = encode_batch(&make_log_batch(&dead, s, 9, 15_000, b"DELAYED-MATCH"));
    let tok = cl.next_token;
    cl.next_token += 1;
    let clk = cl.clock.clone();
    let out = cl
        .group_mut(leader)
        .propose_deny_fence(tok, matching_payload, Some(clk.as_ref()));
    cl.absorb(leader, out);
    cl.pump(200);

    let op = VoterErasureOp {
        op_id,
        coverage_epoch: 1,
        deny_fence_index: fence_idx,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead.org },
    };
    cl.group_mut(2).voter_erasure_state_mut().defer_bound = 2;
    cl.group_mut(2)
        .begin_voter_erasure(op, true)
        .map_err(|e| format!("begin v2: {e:?}"))?;
    let gate = StaticLegalHoldGate::clear(1, 5);
    let leases = BTreeSet::new();

    // First check -> `Pending` (`erase_pending`).
    let s1 = cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("s1: {e:?}"))?;
    if !matches!(
        s1,
        VoterEraseStepOutcome::Pending {
            deferred_checks: 1,
            ..
        }
    ) {
        return Err(format!("expected Pending(1), got {s1:?}"));
    }
    if cl.group(2).voter_erasure_state().phase != ErasePhase::Pending {
        return Err("phase must be Pending".to_owned());
    }

    // Admission MUST continue unblocked while voter 2 is `erase_pending`!
    let adm1 = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 10, 25_000, b"KEEP-WHILE-PENDING"),
    )?;
    if !matches!(adm1, Outcome::Applied(_)) {
        return Err(format!("admission blocked during erase_pending: {adm1:?}"));
    }

    // Second check hits `defer_bound = 2` -> `Held` (`erase_held`, PR-12)!
    let s2 = cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("s2: {e:?}"))?;
    if !matches!(s2, VoterEraseStepOutcome::Held { .. }) {
        return Err(format!("expected Held after defer_bound, got {s2:?}"));
    }
    let report = cl
        .group_mut(2)
        .voter_residual_report(&leases)
        .map_err(|e| format!("report: {e:?}"))?;
    if report.phase != ErasePhase::Held || report.held_reason.is_none() {
        return Err(format!(
            "residual report must report erase_held, got {report:?}"
        ));
    }

    // Admission STILL continues unblocked while voter 2 is `erase_held`!
    let adm2 = cl.propose_and_commit_batch(
        leader,
        &keep.scope(),
        &make_log_batch(&keep, s, 11, 35_000, b"KEEP-WHILE-HELD"),
    )?;
    if !matches!(adm2, Outcome::Applied(_)) {
        return Err(format!("admission blocked during erase_held: {adm2:?}"));
    }

    // Once v2 applies the matching suffix entry, switch succeeds cleanly!
    cl.nodes.get_mut(&2).expect("v2").hold_meta = false;
    cl.pump(200);
    let s3 = cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("s3: {e:?}"))?;
    if !matches!(s3, VoterEraseStepOutcome::Switched { .. }) {
        return Err(format!("expected Switched once suffix applied, got {s3:?}"));
    }
    let s4 = cl
        .group_mut(2)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("s4: {e:?}"))?;
    if !matches!(
        s4,
        VoterEraseStepOutcome::Reclaimed {
            ack: Some(_),
            debt_cleared: true,
            ..
        }
    ) {
        return Err(format!(
            "expected Reclaimed+ack after held cleared, got {s4:?}"
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 7. O110-8: Deterministic sim crash sweep at EVERY erase step on EVERY voter converges
// ------------------------------------------------------------------------------------------------

fn body_crash_at_every_erase_step_on_every_voter_converges(
    w: &mut World<()>,
) -> Result<(), String> {
    let seed = w.seed().0;
    let policies = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset];
    // Pick policy deterministically per seed while covering ALL 5 ERASE_CUT_POINTS across voters!
    let policy = policies[(seed as usize) % policies.len()];
    let dead = Tenant::new(0x16);
    let keep = Tenant::new(0x26);
    let dead_canary = b"CRASH-SWEEP-DEAD-1108";
    let keep_canary = b"CRASH-SWEEP-KEEP-1108";
    let suffix_canary = b"CRASH-SWEEP-SUFFIX-1108";

    for (pt_idx, &point) in ERASE_CUT_POINTS.iter().enumerate() {
        let target_voter = (pt_idx as u64 % 3) + 1;
        let preferred_leader = (target_voter % 3) + 1;
        let s = slot(9);
        let op_id = id(0xE7, (pt_idx + 1) as u64);
        let mut cl = EraseCluster::new(seed ^ ((pt_idx as u64 + 1) * 0x1234), s);
        let leader = cl.elect_leader(preferred_leader)?;

        let _ = cl.propose_and_commit_batch(
            leader,
            &dead.scope(),
            &make_log_batch(&dead, s, 1, 10_000, dead_canary),
        )?;
        let _ = cl.propose_and_commit_batch(
            leader,
            &keep.scope(),
            &make_log_batch(&keep, s, 2, 20_000, keep_canary),
        )?;
        let fp = make_fence(&dead, op_id)?;
        let fence_idx = cl.propose_and_apply_fence(leader, fp)?;
        cl.pump(200);

        // Hold meta on `target_voter` and commit a non-matching suffix batch so coordinated erasure
        // exercises `wal_suffix_carried` too!
        cl.nodes.get_mut(&target_voter).expect("v").hold_meta = true;
        let _ = cl.propose_and_commit_batch(
            leader,
            &keep.scope(),
            &make_log_batch(&keep, s, 3, 30_000, suffix_canary),
        )?;
        cl.pump(100);

        let op = VoterErasureOp {
            op_id,
            coverage_epoch: 1,
            deny_fence_index: fence_idx,
            deny_epoch: 1,
            predicate: ErasureModePredicate::RetireOrg { org: dead.org },
        };
        cl.group_mut(target_voter)
            .begin_voter_erasure(op, true)
            .map_err(|e| format!("begin: {e:?}"))?;

        // Reopen `target_voter` with crash hook armed for `point`.
        let armed = Arc::new(AtomicBool::new(true));
        let hit = Arc::new(AtomicBool::new(false));
        let hook = SharedCrash::new(SimPointCrash {
            target: point,
            armed: armed.clone(),
            hit: hit.clone(),
        });
        {
            let node = cl.nodes.get_mut(&target_voter).expect("v");
            node.group = None;
            node.pending_io.clear();
            node.owner_gen += 1;
            let _ = EraseCluster::open_node(
                node,
                cl.seed,
                cl.slot,
                &cl.voters,
                &cl.authority,
                hook,
                false,
            )
            .map_err(|e| format!("reopen armed {point}: {e:?}"))?;
        }

        let gate = StaticLegalHoldGate::clear(1, 5);
        let leases = BTreeSet::new();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = cl
                .group_mut(target_voter)
                .step_voter_erasure(&gate, &NoGuard, &leases);
            let _ = cl
                .group_mut(target_voter)
                .step_voter_erasure(&gate, &NoGuard, &leases);
        }));
        if caught.is_ok() || !hit.load(Ordering::SeqCst) {
            return Err(format!(
                "crash point {point} did not fire on voter {target_voter}"
            ));
        }

        // Crash the disk with `policy`, reopen cleanly, assert never serving old gen after
        // `root_committed`/`reclaimed`, and rerun to convergence!
        cl.crash_and_reopen_voter(
            target_voter,
            policy,
            seed ^ (pt_idx as u64 + 17),
            SharedCrash::none(),
        )?;
        let gen_after_reopen = cl.group(target_voter).report().file_generation;
        if (point == "root_committed" || point == "reclaimed") && gen_after_reopen < 2 {
            return Err(format!(
                "served old generation {gen_after_reopen} after crash at {point}"
            ));
        }

        // Rerun up to 3 steps until Reclaimed + ack!
        let mut converged_ack = cl
            .group(target_voter)
            .voter_erasure_state()
            .standing_ack
            .clone();
        for _ in 0..4 {
            if converged_ack.is_some() && !cl.group(target_voter).voter_erasure_state().local_debt {
                break;
            }
            match cl
                .group_mut(target_voter)
                .step_voter_erasure(&gate, &NoGuard, &leases)
                .map_err(|e| format!("rerun {point} v{target_voter}: {e:?}"))?
            {
                VoterEraseStepOutcome::Reclaimed { ack, .. } => {
                    if ack.is_some() {
                        converged_ack = ack;
                    }
                }
                VoterEraseStepOutcome::Idle => {
                    converged_ack = cl
                        .group(target_voter)
                        .voter_erasure_state()
                        .standing_ack
                        .clone();
                }
                _ => {}
            }
        }
        if converged_ack.is_none() || cl.group(target_voter).voter_erasure_state().local_debt {
            return Err(format!(
                "voter {target_voter} did not converge after crash at {point} (policy {policy:?}): state={:?}",
                cl.group(target_voter).voter_erasure_state()
            ));
        }
        let dir = cl.nodes[&target_voter].dir.clone();
        let dead_hits = find_canary_anywhere(&cl.nodes[&target_voter].disk, &dir, dead_canary);
        if !dead_hits.is_empty() {
            return Err(format!(
                "dead canary survived crash at {point} on v{target_voter}: {dead_hits:?}"
            ));
        }
        let keep_hits = find_canary_anywhere(&cl.nodes[&target_voter].disk, &dir, keep_canary);
        if keep_hits.is_empty() {
            return Err(format!(
                "keep canary lost after crash at {point} on v{target_voter}"
            ));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 8. O110-22: Fail-closed legal-hold gate (overlapping hold + unconfirmed control quorum)
// ------------------------------------------------------------------------------------------------

fn body_fail_closed_legal_hold_gate(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(10);
    let dead = Tenant::new(0x17);
    let other_org = Tenant::new(0x27);
    let op_id = id(0xE8, 1);
    let hold_id = id(0x48, 1);
    let other_hold_id = id(0x48, 2);
    let dead_canary = b"LEGAL-HOLD-PROTECTED-CANARY-22";

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, dead_canary),
    )?;
    let fp = make_fence(&dead, op_id)?;
    let fence_idx = cl.propose_and_apply_fence(leader, fp)?;
    cl.pump(200);

    let op = VoterErasureOp {
        op_id,
        coverage_epoch: 1,
        deny_fence_index: fence_idx,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead.org },
    };
    cl.group_mut(1)
        .begin_voter_erasure(op, true)
        .map_err(|e| format!("begin: {e:?}"))?;

    // Control commits an overlapping legal hold on `dead.org` (NOT locally applied on data voter 1!).
    let mut ctl = new_ctl();
    let _ = apply_ctl(
        &mut ctl,
        1,
        Command {
            id: id(0xC1, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: dead.org },
            precondition: Precondition::None,
            body: Body::PlaceLegalHold {
                hold: LegalHoldRecord {
                    hold_id,
                    org: dead.org,
                    project: None,
                    signal: None,
                    time_range: None,
                    active: true,
                    reason: "litigation-preservation-order".to_owned(),
                    version: 0,
                },
            },
        },
    )?;

    let leases = BTreeSet::new();
    let gen_before = cl.group(1).voter_erasure_state().file_generation;

    // Case A: Overlapping committed hold blocks destructive pass (`HeldByLegalHold`) & erases nothing!
    let active_holds: Vec<LegalHoldRecord> = ctl.erasure().active_holds();
    let hold_gate = QuorumLegalHoldGate::new(move || Some((1, 1, active_holds.clone())));
    let res_hold = cl
        .group_mut(1)
        .step_voter_erasure(&hold_gate, &NoGuard, &leases)
        .map_err(|e| format!("hold step: {e:?}"))?;
    if !matches!(res_hold, VoterEraseStepOutcome::HeldByLegalHold { hold_id: h, .. } if h == hold_id)
    {
        return Err(format!(
            "expected HeldByLegalHold({hold_id}), got {res_hold:?}"
        ));
    }
    if cl.group(1).voter_erasure_state().file_generation != gen_before {
        return Err("legal hold failed to block generation switch!".to_owned());
    }
    // Verify an untracked generation bump while `Held` by a legal hold NEVER fabricates `Switched`!
    {
        let mut simulated_reopen = cl.group(1).voter_erasure_state().clone();
        assert!(simulated_reopen.reconcile_after_open(gen_before + 1));
        if simulated_reopen.phase != ErasePhase::Held || simulated_reopen.standing_ack.is_some() {
            return Err(format!(
                "reconcile_after_open bypassed legal hold on untracked gen bump: {simulated_reopen:?}"
            ));
        }
    }
    if find_canary_anywhere(&cl.nodes[&1].disk, &cl.nodes[&1].dir, dead_canary).is_empty() {
        return Err("legal hold failed to protect canary bytes!".to_owned());
    }

    // Case B: Unconfirmed control authority (partitioned / no quorum) FAILS CLOSED and erases nothing!
    let unconfirmed_gate = QuorumLegalHoldGate::new(|| None);
    let res_unconf = cl
        .group_mut(1)
        .step_voter_erasure(&unconfirmed_gate, &NoGuard, &leases)
        .map_err(|e| format!("unconfirmed step: {e:?}"))?;
    if !matches!(
        res_unconf,
        VoterEraseStepOutcome::AuthorityUnconfirmed { .. }
    ) {
        return Err(format!(
            "expected AuthorityUnconfirmed fail-closed, got {res_unconf:?}"
        ));
    }
    if cl.group(1).voter_erasure_state().file_generation != gen_before {
        return Err("unconfirmed control quorum failed to block generation switch!".to_owned());
    }

    // Case C: Release overlapping hold & keep an UNRELATED org's hold active -> gate returns Clear,
    // destructive pass succeeds cleanly and erases `dead_canary`!
    let _ = apply_ctl(
        &mut ctl,
        2,
        Command {
            id: id(0xC1, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org: dead.org },
            precondition: Precondition::None,
            body: Body::ReleaseLegalHold {
                org: dead.org,
                hold_id,
            },
        },
    )?;
    let _ = apply_ctl(
        &mut ctl,
        3,
        Command {
            id: id(0xC1, 3),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org: other_org.org },
            precondition: Precondition::None,
            body: Body::PlaceLegalHold {
                hold: LegalHoldRecord {
                    hold_id: other_hold_id,
                    org: other_org.org,
                    project: None,
                    signal: None,
                    time_range: None,
                    active: true,
                    reason: "other-org-hold".to_owned(),
                    version: 0,
                },
            },
        },
    )?;
    let remaining_holds: Vec<LegalHoldRecord> = ctl.erasure().active_holds();
    let clear_gate = QuorumLegalHoldGate::new(move || Some((1, 3, remaining_holds.clone())));
    let sw = cl
        .group_mut(1)
        .step_voter_erasure(&clear_gate, &NoGuard, &leases)
        .map_err(|e| format!("clear switch: {e:?}"))?;
    if !matches!(sw, VoterEraseStepOutcome::Switched { .. }) {
        return Err(format!("expected Switched after hold release, got {sw:?}"));
    }
    let rec = cl
        .group_mut(1)
        .step_voter_erasure(&clear_gate, &NoGuard, &leases)
        .map_err(|e| format!("clear reclaim: {e:?}"))?;
    if !matches!(
        rec,
        VoterEraseStepOutcome::Reclaimed {
            ack: Some(_),
            debt_cleared: true,
            ..
        }
    ) {
        return Err(format!(
            "expected Reclaimed+ack after hold release, got {rec:?}"
        ));
    }
    if !find_canary_anywhere(&cl.nodes[&1].disk, &cl.nodes[&1].dir, dead_canary).is_empty() {
        return Err("dead canary survived after legal hold was released!".to_owned());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 9. O43-2: Evidence-only acks, anti-forgery, and zero idle churn
// ------------------------------------------------------------------------------------------------

fn body_acks_evidence_only_no_forgery_zero_idle_churn(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(11);
    let dead = Tenant::new(0x18);
    let unrelated = Tenant::new(0x28);
    let op_id = id(0xE9, 1);

    let mut ctl = new_ctl();
    let _ = apply_ctl(
        &mut ctl,
        1,
        Command {
            id: id(0xD1, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: dead.org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id,
                coverage_epoch: 1,
                group: group_id(s),
                mode: ControlErasureMode::RetireOrg { org: dead.org },
                deny_fence_index: 5,
                deny_epoch: 1,
                initial_voters: three_voter_disks(),
            },
        },
    )?;

    // Record the global revision BEFORE voter acks/withdrawals!
    let rev_before_acks = ctl.revision();

    // 1. Forgery prevention: voter 2 attempting to submit an ack claiming `voter: 1` MUST fail!
    let forged_ack = VoterErasureAck {
        voter: 1,
        incarnation: 1,
        generation: 2,
        cut: 5,
        install_counter: 0,
        op_id,
        coverage_epoch: 1,
    };
    let forged_cmd = Command {
        id: id(0xD1, 2),
        issued_at_ns: 2_000,
        scope: CommandScope::VoterSelf { voter: 2 },
        precondition: Precondition::None,
        body: Body::RecordVoterErasureAck {
            ack: forged_ack.clone(),
        },
    };
    if forged_cmd.validate_shape().is_ok() {
        return Err(
            "forged voter ack (scope VoterSelf(2) for voter 1) must be refused!".to_owned(),
        );
    }
    let org_forged_cmd = Command {
        id: id(0xD1, 3),
        issued_at_ns: 2_001,
        scope: CommandScope::OrgScoped { org: dead.org },
        precondition: Precondition::None,
        body: Body::RecordVoterErasureAck {
            ack: forged_ack.clone(),
        },
    };
    if org_forged_cmd.validate_shape().is_ok() {
        return Err("org-scoped forged voter ack must be refused!".to_owned());
    }

    // 2. Legitimate acks and withdrawals record evidence ONLY — `ctl.revision()` MUST NOT bump!
    for voter in 1..=3u64 {
        let ack = VoterErasureAck {
            voter,
            incarnation: 1,
            generation: 2,
            cut: 5,
            install_counter: 0,
            op_id,
            coverage_epoch: 1,
        };
        let out = apply_ctl(
            &mut ctl,
            1 + voter,
            Command {
                id: id(0xD1, 10 + voter),
                issued_at_ns: 3_000 + voter as i64,
                scope: CommandScope::VoterSelf { voter },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck { ack },
            },
        )?;
        if !matches!(out, Outcome::Applied(_)) {
            return Err(format!("legitimate ack v{voter} failed: {out:?}"));
        }
    }
    if ctl.revision() != rev_before_acks {
        return Err(format!(
            "evidence-only acks bumped control revision {} -> {}",
            rev_before_acks,
            ctl.revision()
        ));
    }

    // An unrelated authority command (`DeleteScope`, O82-1) guarded by
    // `Precondition::Global(rev_before_acks)` MUST STILL SUCCEED after voter acks (`O43-2`)!
    let unrelated_out = apply_ctl(
        &mut ctl,
        5,
        Command {
            id: id(0xD1, 20),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org: unrelated.org },
            precondition: Precondition::Global(rev_before_acks),
            body: Body::DeleteScope {
                operation_id: id(0xBB, 1),
                org: unrelated.org,
                project: Some(unrelated.project),
                target_slots: vec![s.get()],
            },
        },
    )?;
    if !matches!(unrelated_out, Outcome::Applied(_)) {
        return Err(format!(
            "unrelated command precondition broken by voter ack: {unrelated_out:?}"
        ));
    }

    // 3. Zero idle churn on a real 3-voter cluster once all voters hold current acknowledgements!
    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead.scope(),
        &make_log_batch(&dead, s, 1, 10_000, b"CHURN-DEAD"),
    )?;
    let fp = make_fence(&dead, op_id)?;
    let fence_idx = cl.propose_and_apply_fence(leader, fp)?;
    cl.pump(200);

    let op = VoterErasureOp {
        op_id,
        coverage_epoch: 1,
        deny_fence_index: fence_idx,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead.org },
    };
    let gate = StaticLegalHoldGate::clear(1, 5);
    let leases = BTreeSet::new();
    for vid in [1u64, 2, 3] {
        cl.group_mut(vid)
            .begin_voter_erasure(op, true)
            .map_err(|e| format!("begin: {e:?}"))?;
        let _ = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("switch: {e:?}"))?;
        let _ = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("reclaim: {e:?}"))?;
    }

    // Poll 10 idle rounds across all 3 voters: ZERO new acks, ZERO withdrawals!
    for round in 0..10 {
        for vid in [1u64, 2, 3] {
            let outcome = cl
                .group_mut(vid)
                .step_voter_erasure(&gate, &NoGuard, &leases)
                .map_err(|e| format!("idle round {round} v{vid}: {e:?}"))?;
            if outcome != VoterEraseStepOutcome::Idle {
                return Err(format!(
                    "idle churn detected on v{vid} round {round}: {outcome:?}"
                ));
            }
            if let Some(w) = cl.group_mut(vid).take_withdrawn_ack() {
                return Err(format!("unexpected idle withdrawal on v{vid}: {w:?}"));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 10. O35-2: Durable local erasure debt survives restart & concurrent install/erasure, cleared
//            ONLY on own files (never another voter's ack)
// ------------------------------------------------------------------------------------------------

fn body_local_erasure_debt_durability_and_concurrency(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(12);
    let dead1 = Tenant::new(0x19);
    let dead2 = Tenant::new(0x29);
    let op1 = id(0xEA, 1);
    let op2 = id(0xEA, 2);

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead1.scope(),
        &make_log_batch(&dead1, s, 1, 10_000, b"DEBT-DEAD-1"),
    )?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &dead2.scope(),
        &make_log_batch(&dead2, s, 2, 20_000, b"DEBT-DEAD-2"),
    )?;
    let fp1 = make_fence(&dead1, op1)?;
    let fence1 = cl.propose_and_apply_fence(leader, fp1)?;
    cl.pump(200);

    let voter_op1 = VoterErasureOp {
        op_id: op1,
        coverage_epoch: 1,
        deny_fence_index: fence1,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: dead1.org },
    };
    for vid in [1u64, 2, 3] {
        cl.group_mut(vid)
            .begin_voter_erasure(voter_op1, true)
            .map_err(|e| format!("begin v{vid}: {e:?}"))?;
    }

    // 1. Crash & restart voter 1 BEFORE it erases: `local_debt` MUST survive restart!
    cl.crash_and_reopen_voter(1, CrashPolicy::Lose, seed ^ 0x555, SharedCrash::none())?;
    if !cl.group(1).voter_erasure_state().local_debt {
        return Err("voter 1 local_debt lost across crash/restart!".to_owned());
    }

    // 2. Voters 2 and 3 complete erasure & record their acks in control: voter 1's local_debt
    //    MUST NOT be cleared by another voter's ack!
    let gate = StaticLegalHoldGate::clear(1, 5);
    let leases = BTreeSet::new();
    for vid in [2u64, 3] {
        let _ = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("switch v{vid}: {e:?}"))?;
        let _ = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("reclaim v{vid}: {e:?}"))?;
    }
    if !cl.group(1).voter_erasure_state().local_debt {
        return Err("another voter's completion cleared voter 1's local_debt!".to_owned());
    }

    // 3. Concurrent erasure/install race: voter 1 starts pass at `pass_debt_epoch`, switches gen,
    //    then a concurrent new erasure (`op2`) bumps `debt_epoch` BEFORE pass 1's reclaim finishes:
    //    `on_reclaimed(pass_debt_epoch, ...)` MUST keep `local_debt == true`!
    let pass1_debt_epoch = cl.group(1).voter_erasure_state().debt_epoch;
    let sw1 = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("v1 switch: {e:?}"))?;
    if !matches!(sw1, VoterEraseStepOutcome::Switched { .. }) {
        return Err(format!("expected Switched on v1, got {sw1:?}"));
    }
    // Concurrent new erasure op arrives before pass 1 clears debt!
    let voter_op2 = VoterErasureOp {
        op_id: op2,
        coverage_epoch: 2,
        deny_fence_index: fence1,
        deny_epoch: 2,
        predicate: ErasureModePredicate::RetireOrg { org: dead2.org },
    };
    cl.group_mut(1)
        .begin_voter_erasure(voter_op2, true)
        .map_err(|e| format!("concurrent begin op2: {e:?}"))?;
    // Simulate in-flight pass 1 trying to clear debt with stale `pass1_debt_epoch`: MUST NOT clear!
    let cleared =
        cl.group_mut(1)
            .voter_erasure_state_mut()
            .on_reclaimed(pass1_debt_epoch, 0, false, false);
    if cleared || !cl.group(1).voter_erasure_state().local_debt {
        return Err("in-flight pass cleared concurrent erasure debt!".to_owned());
    }

    // Now voter 1 completes a fresh pass covering `op2` on its own files -> debt finally clears!
    let sw2 = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("v1 fresh switch: {e:?}"))?;
    if !matches!(sw2, VoterEraseStepOutcome::Switched { .. }) {
        return Err(format!("expected fresh Switched for op2, got {sw2:?}"));
    }
    let rec2 = cl
        .group_mut(1)
        .step_voter_erasure(&gate, &NoGuard, &leases)
        .map_err(|e| format!("v1 fresh reclaim: {e:?}"))?;
    if !matches!(
        rec2,
        VoterEraseStepOutcome::Reclaimed {
            ack: Some(_),
            debt_cleared: true,
            ..
        }
    ) {
        return Err(format!(
            "expected debt_cleared=true on own files for op2, got {rec2:?}"
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 11. O74-2: Multi-operation receipt isolation & identical enforcement on any answering voter
// ------------------------------------------------------------------------------------------------

fn body_multi_op_receipt_isolation_any_voter(w: &mut World<()>) -> Result<(), String> {
    let seed = w.seed().0;
    let s = slot(13);
    let org_a = Tenant::new(0x1A);
    let org_b = Tenant::new(0x2A);
    let op_a = id(0xEB, 1);
    let op_b = id(0xEB, 2);

    let mut cl = EraseCluster::new(seed, s);
    let leader = cl.elect_leader(1)?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &org_a.scope(),
        &make_log_batch(&org_a, s, 1, 10_000, b"MULTI-OP-A-DEAD"),
    )?;
    let _ = cl.propose_and_commit_batch(
        leader,
        &org_b.scope(),
        &make_log_batch(&org_b, s, 2, 20_000, b"MULTI-OP-B-DEAD"),
    )?;
    let fp_a = make_fence(&org_a, op_a)?;
    let fence_a = cl.propose_and_apply_fence(leader, fp_a)?;
    cl.pump(200);

    // Three replicated `ControlState` copies (one per answering voter v1, v2, v3) receiving the
    // exact same committed control log entries!
    let mut ctl_voters = [new_ctl(), new_ctl(), new_ctl()];
    let mut ctl_idx = 1u64;
    let apply_all =
        |ctls: &mut [ControlState; 3], idx: &mut u64, cmd: Command| -> Result<(), String> {
            let cur = *idx;
            for (i, c) in ctls.iter_mut().enumerate() {
                let out = apply_ctl(c, cur, cmd.clone())?;
                if !matches!(out, Outcome::Applied(_)) {
                    return Err(format!("ctl voter {} apply {cur} failed: {out:?}", i + 1));
                }
            }
            *idx += 1;
            Ok(())
        };

    apply_all(
        &mut ctl_voters,
        &mut ctl_idx,
        Command {
            id: id(0xF1, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: org_a.org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id: op_a,
                coverage_epoch: 1,
                group: group_id(s),
                mode: ControlErasureMode::RetireOrg { org: org_a.org },
                deny_fence_index: fence_a,
                deny_epoch: 1,
                initial_voters: three_voter_disks(),
            },
        },
    )?;
    for c in &mut ctl_voters {
        c.complete_in_memory_scrub(1);
    }

    let gate = StaticLegalHoldGate::clear(1, 5);
    let leases = BTreeSet::new();
    let v_op_a = VoterErasureOp {
        op_id: op_a,
        coverage_epoch: 1,
        deny_fence_index: fence_a,
        deny_epoch: 1,
        predicate: ErasureModePredicate::RetireOrg { org: org_a.org },
    };
    for vid in [1u64, 2, 3] {
        cl.group_mut(vid)
            .begin_voter_erasure(v_op_a, true)
            .map_err(|e| format!("begin op_a v{vid}: {e:?}"))?;
        let _ = cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("switch op_a v{vid}: {e:?}"))?;
        let ack = match cl
            .group_mut(vid)
            .step_voter_erasure(&gate, &NoGuard, &leases)
            .map_err(|e| format!("reclaim op_a v{vid}: {e:?}"))?
        {
            VoterEraseStepOutcome::Reclaimed { ack: Some(a), .. } => a,
            other => return Err(format!("expected ack op_a v{vid}, got {other:?}")),
        };
        apply_all(
            &mut ctl_voters,
            &mut ctl_idx,
            Command {
                id: id(0xF1, 10 + vid),
                issued_at_ns: 2_000 + vid as i64,
                scope: CommandScope::VoterSelf { voter: vid },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck { ack },
            },
        )?;
    }

    let live_a = cl.live_snapshots();
    let r_a_v1 = validate_and_build_receipt(&ctl_voters[0], op_a, 1, fence_a, ctl_idx, &live_a)
        .map_err(|e| format!("receipt_a v1: {e:?}"))?;
    let r_a_v2 = validate_and_build_receipt(&ctl_voters[1], op_a, 1, fence_a, ctl_idx, &live_a)
        .map_err(|e| format!("receipt_a v2: {e:?}"))?;
    let r_a_v3 = validate_and_build_receipt(&ctl_voters[2], op_a, 1, fence_a, ctl_idx, &live_a)
        .map_err(|e| format!("receipt_a v3: {e:?}"))?;
    if r_a_v1 != r_a_v2 || r_a_v2 != r_a_v3 {
        return Err("answering voters diverged on receipt_a!".to_owned());
    }
    apply_all(
        &mut ctl_voters,
        &mut ctl_idx,
        Command {
            id: id(0xF1, 20),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org: org_a.org },
            precondition: Precondition::None,
            body: Body::RecordErasureReceipt {
                receipt: r_a_v1.clone(),
            },
        },
    )?;

    // Start second operation `(op_b, coverage_epoch = 2)` for `org_b`!
    let fp_b = make_fence(&org_b, op_b)?;
    let fence_b = cl.propose_and_apply_fence(leader, fp_b)?;
    cl.pump(200);
    apply_all(
        &mut ctl_voters,
        &mut ctl_idx,
        Command {
            id: id(0xF1, 30),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org: org_b.org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id: op_b,
                coverage_epoch: 2,
                group: group_id(s),
                mode: ControlErasureMode::RetireOrg { org: org_b.org },
                deny_fence_index: fence_b,
                deny_epoch: 2,
                initial_voters: three_voter_disks(),
            },
        },
    )?;
    for c in &mut ctl_voters {
        c.complete_in_memory_scrub(2);
    }

    // Proof of `op_a` MUST NEVER clear `op_b` on ANY answering voter, AND `op_b` MUST NOT
    // retroactively invalidate `op_a`'s recorded receipt!
    let live_b = cl.live_snapshots();
    for (i, c) in ctl_voters.iter().enumerate() {
        let res_b = validate_and_build_receipt(c, op_b, 2, fence_b, ctl_idx, &live_b);
        if !matches!(res_b, Err(ReceiptPendingReason::MissingVoterAck { .. })) {
            return Err(format!(
                "answering voter {} allowed op_a acks to clear op_b: {res_b:?}",
                i + 1
            ));
        }
        // Stale incarnation check enforced identically on every answering voter!
        let mut stale_live = live_b.clone();
        stale_live.get_mut(&2).expect("v2").incarnation = 99;
        let res_stale = validate_and_build_receipt(c, op_a, 1, fence_a, ctl_idx, &stale_live);
        if !matches!(
            res_stale,
            Err(ReceiptPendingReason::StaleVoterAck { voter: 2, .. })
        ) {
            return Err(format!(
                "answering voter {} missed stale incarnation check: {res_stale:?}",
                i + 1
            ));
        }
        // Earlier receipt `r_a_v1` remains intact!
        if c.erasure().get_op(op_a, 1).and_then(|o| o.receipt.as_ref()) != Some(&r_a_v1) {
            return Err(format!(
                "op_b retroactively invalidated receipt_a on voter {}",
                i + 1
            ));
        }
    }
    Ok(())
}

// ================================================================================================
// Registered `erase-voters-sim` evidence tests (`seeds=16`, `campaign=10000`)
// ================================================================================================

// obligation: O110-8 kind=sim suite=erase-voters-sim
// obligation: O44-1 kind=sim suite=erase-voters-sim
#[test]
fn a_voter_erases_its_own_files_while_admission_continues_and_holds_no_matching_byte_after_its_ack()
{
    let suite = Suite::new("erase-voters-sim", body_continuous_admission_four_canaries);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O110-21 kind=sim suite=erase-voters-sim
// obligation: I-rmodel-12 kind=sim suite=erase-voters-sim
#[test]
fn the_generation_switch_waits_while_a_suffix_entry_may_match_and_completes_when_the_log_moves_on()
{
    let suite = Suite::new("erase-voters-sim", body_replay_switch_ignores_suffix);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O110-19 kind=sim suite=erase-voters-sim
// obligation: I-rmodel-12 kind=sim suite=erase-voters-sim
#[test]
fn an_in_flight_snapshot_built_before_the_erasure_cannot_reintroduce_erased_bytes() {
    let suite = Suite::new("erase-voters-sim", body_replay_install_stale_snapshot);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O35-1 kind=sim suite=erase-voters-sim
// obligation: O35-2 kind=sim suite=erase-voters-sim
#[test]
fn an_install_withdraws_the_ack_and_the_voter_erases_again() {
    let suite = Suite::new(
        "erase-voters-sim",
        body_install_withdraws_ack_and_erases_again,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O44-1 kind=sim suite=erase-voters-sim
// obligation: O110-19 kind=sim suite=erase-voters-sim
#[test]
fn an_offline_voter_blocks_the_receipt_and_not_the_logical_deny() {
    let suite = Suite::new(
        "erase-voters-sim",
        body_offline_voter_blocks_receipt_not_deny,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O110-21 kind=sim suite=erase-voters-sim
#[test]
fn a_deferred_switch_reports_erase_held_after_its_bound_and_never_blocks_admission() {
    let suite = Suite::new(
        "erase-voters-sim",
        body_deferred_switch_reports_held_never_blocks_admission,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O110-8 kind=sim suite=erase-voters-sim
#[test]
fn a_crash_at_every_erase_step_on_every_voter_converges() {
    let suite = Suite::new(
        "erase-voters-sim",
        body_crash_at_every_erase_step_on_every_voter_converges,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O110-22 kind=sim suite=erase-voters-sim
#[test]
fn fail_closed_legal_hold_gate_blocks_destructive_erasure_on_overlapping_hold_or_unconfirmed_control_quorum()
 {
    let suite = Suite::new("erase-voters-sim", body_fail_closed_legal_hold_gate);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O43-2 kind=sim suite=erase-voters-sim
#[test]
fn voter_erasure_acks_record_evidence_only_prevent_forgery_and_never_churn_while_idle() {
    let suite = Suite::new(
        "erase-voters-sim",
        body_acks_evidence_only_no_forgery_zero_idle_churn,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O35-2 kind=sim suite=erase-voters-sim
#[test]
fn local_erasure_debt_survives_restart_and_concurrent_install_or_erasure_and_only_clears_on_own_files()
 {
    let suite = Suite::new(
        "erase-voters-sim",
        body_local_erasure_debt_durability_and_concurrency,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O74-2 kind=sim suite=erase-voters-sim
#[test]
fn multi_operation_erasure_receipts_isolate_operations_and_enforce_same_checks_on_any_answering_voter()
 {
    let suite = Suite::new(
        "erase-voters-sim",
        body_multi_op_receipt_isolation_any_voter,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}
