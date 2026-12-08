//! The single-voter group under the simulator: crash and restart at every operation boundary, faulty disks, histories
//! checked against the spec model, the early-ACK schedule of the TLA+ model replayed against the real core, and the
//! process-kill tests with a parent-side witness of the reply (Task 1.6).
//!
//! Crash evidence is named honestly: `kind=sim` tests power-cycle a `SimDisk` (every operation boundary, unsynced data
//! lost, kept or kept per sector); `kind=process-kill` tests SIGKILL a child at a named point and reopen in a fresh
//! process, which proves restart, not power loss.

#![allow(
    clippy::single_match,
    clippy::match_like_matches_macro,
    clippy::type_complexity
)]

mod common;
mod group_support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use group_support::*;
use sp_model::{Cause, Code, Id, NormalizedBatch, Outcome, Receipt, RouteSlot, Signal, Value};
use sp_sim::history::{
    self, Call, KvModel, OpId, Reply as HReply, Row, Snapshot, check_durable, check_linearizable,
};
use sp_sim::{CrashPolicy, Disk, DiskConfig, Rng, Seed, SimDisk, Suite, World, WorldConfig, sim};
use sp_storage::apply::EntryOutcome;
use sp_storage::deny::DenyEpoch;
use sp_storage::engine::{Engine, EngineConfig};
use sp_storage::group::{
    Action, Event, GroupCore, GroupCoreConfig, Milestone, OpMeta, ReleaseGate,
};
use sp_storage::meta::ReceiptKey;
use sp_storage::sim_suite::{ProbeState, SharedDisk, SimEvent, SimGroup, SimGroupConfig};
use sp_storage::store::SharedCrash;
use sp_storage::wal::{CreateParams, HardState, WalPaths};

/// Sorts the actions of the core: WAL steps are kept to be completed, the rest is counted.
fn take(
    actions: Vec<Action>,
    pending: &mut std::collections::VecDeque<sp_storage::wal::Action>,
    replies: &mut usize,
    meta_requests: &mut usize,
) {
    for action in actions {
        match action {
            Action::Wal(w) => pending.push_back(w),
            Action::CommitMeta { .. } => *meta_requests += 1,
            Action::PublishView { .. } => {}
            Action::Reply { .. } => *replies += 1,
        }
    }
}

const SLOT: u16 = 9;
const KEYS: u32 = 3;
/// The domain of the group in the simulated disk: where an engine of the directory `ENGINE_DIR` opens slot `SLOT`.
const ENGINE_DIR: &str = "w";
const DIR: &str = "w/g09";

struct Env {
    disk: SharedDisk<SimDisk>,
    t: Tenant,
    s: RouteSlot,
    deny: Arc<DenyEpoch>,
}

impl Env {
    fn new(seed: u64) -> Env {
        let (disk, _) = sim_disk(seed);
        Env {
            disk,
            t: Tenant::new(),
            s: slot(SLOT),
            deny: Arc::new(DenyEpoch::new()),
        }
    }

    fn open(
        &self,
        world: &World<SimEvent>,
        state: &Arc<ProbeState>,
        acknowledge: bool,
    ) -> Result<SimGroup, sp_model::Fault> {
        self.open_cutting(world, state, acknowledge, u64::MAX)
    }

    /// [`Env::open`] with a group that cuts on its own every `cut_every` commands.
    fn open_cutting(
        &self,
        world: &World<SimEvent>,
        state: &Arc<ProbeState>,
        acknowledge: bool,
        cut_every: u64,
    ) -> Result<SimGroup, sp_model::Fault> {
        SimGroup::open(
            probe(&self.disk, state),
            DIR,
            &SimGroupConfig {
                slot: self.s,
                incarnation: world.incarnation(),
                segment_bytes: 16 * 512,
                cut_every,
                acknowledge,
            },
            self.deny.clone(),
            Arc::new(world.clock().clone()),
        )
    }

    fn meta(&self, group: &SimGroup) -> OpMeta {
        let _ = group;
        OpMeta {
            scope: self.t.scope(),
            org: self.t.org,
            project: self.t.project,
            source: self.t.source,
        }
    }

    fn batch(&self, no: u64, key: u32, value: u64) -> NormalizedBatch {
        batch(
            &self.t,
            self.s,
            no,
            value,
            vec![metric(
                &self.t,
                self.s,
                key as usize,
                no as i64,
                Value::Count(value),
                RETAIN,
            )],
        )
    }

    fn receipt_key(&self, no: u64) -> ReceiptKey {
        ReceiptKey::new(
            self.t.org,
            self.t.project,
            self.t.source,
            self.t.producer,
            self.s.get() as u8,
            batch_id(no),
        )
        .expect("a slot below 64")
    }
}

fn batch_no_of(id: Id) -> u64 {
    u64::from_be_bytes(id.as_bytes()[8..].try_into().expect("eight bytes")) - 1
}

// ---------------------------------------------------------------------------------------------------------------
// The client of the history: a key-value workload over the group

#[derive(Clone, Debug)]
enum Step {
    Write {
        key: u32,
        value: u64,
    },
    Replay {
        of: usize,
    },
    Conflict {
        of: usize,
        value: u64,
        other_key: bool,
    },
    Read {
        key: u32,
    },
    Lookup {
        of: usize,
    },
    Cut,
    Pump(usize),
}

fn plan(rng: &mut impl Rng, steps: usize) -> Vec<Step> {
    let mut out = Vec::new();
    let mut writes = 0usize;
    for _ in 0..steps {
        let pick = rng.below(10);
        let step = match pick {
            0..=3 => {
                writes += 1;
                Step::Write {
                    key: rng.below(u64::from(KEYS)) as u32,
                    value: 1 + rng.below(3),
                }
            }
            4 if writes > 0 => Step::Replay {
                of: rng.below(writes as u64) as usize,
            },
            5 if writes > 0 => Step::Conflict {
                of: rng.below(writes as u64) as usize,
                value: 10 + rng.below(3),
                other_key: rng.below(2) == 1,
            },
            6 => Step::Read {
                key: rng.below(u64::from(KEYS)) as u32,
            },
            7 if writes > 0 => Step::Lookup {
                of: rng.below(writes as u64) as usize,
            },
            8 => Step::Cut,
            _ => Step::Pump(1 + rng.below(6) as usize),
        };
        out.push(step);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Write,
    Replay,
    Conflict,
}

struct ClientOp {
    op: OpId,
    kind: Kind,
    no: u64,
}

struct Client {
    history: history::History,
    ops: BTreeMap<u64, ClientOp>,
    /// The writes made so far: batch number, key and value (the replays and conflicts name them by position).
    writes: Vec<(u64, u32, u64)>,
    committed: BTreeMap<u64, Receipt>,
    /// The first write operation of each batch number: what the apply transactions of an open are attributed to.
    write_ops: BTreeMap<u64, OpId>,
    /// The client operation behind each entry of the log, by the entry index the core gave the proposal: how the
    /// durable outcomes an open witnesses are attributed to operations (a proposal has its index from the proposal on).
    index_ops: BTreeMap<u64, (OpId, Kind, u64)>,
    /// What the apply transactions of the life before the crash decided, by entry index.
    decided: BTreeMap<u64, EntryOutcome>,
    /// The entries whose durable outcome is in the history.
    recorded: BTreeSet<u64>,
    next_token: u64,
    next_no: u64,
}

fn hreceipt(r: &Receipt) -> history::Receipt {
    history::Receipt(r.cursor.index)
}

impl Client {
    fn new(seed: Seed) -> Client {
        Client {
            history: history::History::with_seed(seed),
            ops: BTreeMap::new(),
            writes: Vec::new(),
            committed: BTreeMap::new(),
            write_ops: BTreeMap::new(),
            index_ops: BTreeMap::new(),
            decided: BTreeMap::new(),
            recorded: BTreeSet::new(),
            next_token: 1,
            next_no: 0,
        }
    }

    fn propose(
        &mut self,
        env: &Env,
        world: &mut World<SimEvent>,
        group: &mut SimGroup,
        step: &Step,
    ) {
        let (kind, no, key, value) = match *step {
            Step::Write { key, value } => {
                self.next_no += 1;
                self.writes.push((self.next_no, key, value));
                (Kind::Write, self.next_no, key, value)
            }
            Step::Replay { of } => {
                let (no, key, value) = self.writes[of];
                (Kind::Replay, no, key, value)
            }
            Step::Conflict {
                of,
                value,
                other_key,
            } => {
                let (no, key, _) = self.writes[of];
                // the same identity with other content: another value, and sometimes another series, so that the
                // identity alone (not the equal-time rule of a series) is what rejects it
                let key = if other_key { (key + 1) % KEYS } else { key };
                (Kind::Conflict, no, key, value)
            }
            _ => return,
        };
        let op = self.history.invoke(Call::Write {
            batch: history::BatchId(no),
            key,
            value,
        });
        if group.is_latched() {
            self.history.no_proposal(op);
            self.history.observed(op, HReply::Failed);
            return;
        }
        // a replay has no proposal of its own in the history: its commit evidence is the batch's
        if kind != Kind::Replay {
            self.history.proposed(op);
        }
        let token = self.next_token;
        self.next_token += 1;
        self.ops.insert(token, ClientOp { op, kind, no });
        if kind == Kind::Write {
            self.write_ops.entry(no).or_insert(op);
        }
        let payload = sp_storage::entry::encode_batch(&env.batch(no, key, value));
        let before = group.trace().len();
        group.propose(world, token, env.meta(group), payload);
        // the core gives a proposal its place in the log when it takes it: the index every later witness of this
        // entry (a durable outcome of this life, or of the open after a crash) is attributed by
        if let Some((index, Milestone::Proposed)) = group.trace().get(before).copied() {
            self.index_ops.insert(index, (op, kind, no));
        }
    }

    /// The durable apply transactions the open of a group made: its replay of the entries the metadata had applied
    /// (their outcomes are read back) and of the entries committed in the log that the crash left unapplied (decided
    /// now). A harness witnesses them when the open returns, before the recovery is recorded, and attributes each by
    /// its entry index to the operation that proposed it. An entry decided before the crash must be served with that
    /// very outcome (an admitted entry's receipt included, a replay's original receipt, a rejection's cause). No
    /// client of this life is behind them, so they are not harvested as replies.
    fn witness_replayed(&mut self, group: &mut SimGroup) -> Result<(), String> {
        for (token, index, outcome) in group.take_durable() {
            if token.is_some() {
                continue;
            }
            if let Some(live) = self.decided.get(&index)
                && *live != outcome
            {
                return Err(format!(
                    "entry {index} was decided {live:?} before the crash and is served {outcome:?} after it"
                ));
            }
            let Some((op, kind, no)) = self.index_ops.get(&index).copied() else {
                return Err(format!(
                    "entry {index} is in the recovered log and no client of the life before proposed it"
                ));
            };
            match (kind, outcome) {
                (Kind::Write, EntryOutcome::Admitted(r)) => {
                    if self.recorded.insert(index) {
                        self.committed.entry(no).or_insert(r);
                        self.history.outcome(
                            op,
                            history::Outcome::Applied {
                                index,
                                receipt: hreceipt(&r),
                            },
                        );
                    }
                }
                (Kind::Replay, EntryOutcome::Admitted(r)) => {
                    if let Some(first) = self.committed.get(&no)
                        && *first != r
                    {
                        return Err(format!(
                            "the replay at entry {index} was served {r:?}, not the original receipt {first:?}"
                        ));
                    }
                }
                (Kind::Conflict, EntryOutcome::Rejected(Cause::Conflict)) => {
                    if self.recorded.insert(index) {
                        self.history
                            .outcome(op, history::Outcome::AppliedRejected { index });
                    }
                }
                (kind, outcome) => {
                    return Err(format!(
                        "entry {index} ({kind:?}, batch {no}) is served {outcome:?} after the recovery"
                    ));
                }
            }
        }
        Ok(())
    }

    /// What the group made durable and released since the last call.
    fn harvest(&mut self, group: &mut SimGroup) {
        for (token, index, outcome) in group.take_durable() {
            self.decided.insert(index, outcome.clone());
            let Some(token) = token else { continue };
            let Some(op) = self.ops.get(&token) else {
                continue;
            };
            match (op.kind, outcome) {
                (Kind::Write, EntryOutcome::Admitted(r)) => {
                    self.recorded.insert(index);
                    self.committed.entry(op.no).or_insert(r);
                    self.history.outcome(
                        op.op,
                        history::Outcome::Applied {
                            index,
                            receipt: hreceipt(&r),
                        },
                    );
                }
                (Kind::Conflict, EntryOutcome::Rejected(Cause::Conflict)) => {
                    self.recorded.insert(index);
                    self.history
                        .outcome(op.op, history::Outcome::AppliedRejected { index });
                }
                (Kind::Replay, EntryOutcome::Admitted(r)) => {
                    // a replay is answered with the original receipt: its commit evidence is the batch's, and it has
                    // no proposal or outcome of its own in the history
                    let first = self
                        .committed
                        .get(&op.no)
                        .expect("a replay applies after the write it replays");
                    assert_eq!(*first, r, "a replay did not return the original receipt");
                }
                (kind, outcome) => panic!("{kind:?} was applied as {outcome:?}"),
            }
        }
        for (token, outcome) in group.take_replies() {
            let Some(op) = self.ops.get(&token) else {
                continue;
            };
            let reply = match outcome {
                Outcome::Applied(r) => HReply::Ack {
                    receipt: hreceipt(&r),
                },
                Outcome::AppliedRejected(fault) => {
                    assert_eq!(fault.code(), Code::Conflict);
                    HReply::Rejected
                }
                Outcome::Ambiguous(_) => {
                    self.history.observed(op.op, HReply::Ambiguous);
                    continue;
                }
                Outcome::NotCommitted(_) => {
                    self.history.observed(op.op, HReply::Failed);
                    continue;
                }
            };
            self.history.release(op.op);
            self.history.sent(op.op, reply.clone());
            self.history.observed(op.op, reply);
        }
    }

    fn read(&mut self, env: &Env, group: &mut SimGroup, key: u32) {
        let op = self.history.invoke(Call::Read { key });
        let handle = group.handle(env.t.scope());
        match handle.records(
            env.t.project,
            Signal::Metric,
            &series_key(&env.t, env.s, key as usize),
        ) {
            Ok(rows) => {
                let value = rows.last().map(|r| match r.record.payload {
                    sp_model::Payload::Sample(Value::Count(v)) => v,
                    _ => panic!("a row that is not a counter"),
                });
                self.history.observed(op, HReply::Value(value));
            }
            Err(_) => {} // the read did not complete: it stays pending
        }
    }

    fn lookup(&mut self, env: &Env, group: &mut SimGroup, no: u64) {
        let op = self.history.invoke(Call::Lookup {
            batch: history::BatchId(no),
        });
        match group.lookup(&env.receipt_key(no)) {
            Ok(found) => self.history.observed(
                op,
                HReply::Lookup(found.map(|r| history::Receipt(r.cursor.index))),
            ),
            Err(_) => {}
        }
    }

    /// The whole state a recovery made visible, read through the public seams.
    fn snapshot(&self, env: &Env, group: &mut SimGroup) -> Snapshot {
        let mut snapshot = Snapshot::default();
        let handle = group.handle(env.t.scope());
        for key in 0..KEYS {
            let rows = handle
                .records(
                    env.t.project,
                    Signal::Metric,
                    &series_key(&env.t, env.s, key as usize),
                )
                .expect("a recovered view reads");
            if let Some(last) = rows.last() {
                let sp_model::Payload::Sample(Value::Count(value)) = last.record.payload else {
                    panic!("a row that is not a counter")
                };
                snapshot.rows.insert(
                    key,
                    Row {
                        value,
                        batch: history::BatchId(batch_no_of(last.batch)),
                    },
                );
            }
        }
        for (no, _, _) in &self.writes {
            if let Some(r) = group
                .lookup(&env.receipt_key(*no))
                .expect("a recovered lookup")
            {
                snapshot
                    .receipts
                    .insert(history::BatchId(*no), history::Receipt(r.cursor.index));
            }
        }
        snapshot
    }
}

/// The recovery as a client of the public engine sees it: an engine of the production driver opens the very files the
/// simulated group recovered (`group` is dropped first, it holds the domain), and every batch whose outcome the
/// history witnessed is looked up through `Engine::lookup_receipt` (the production authorization, hash check and
/// liveness) and read through `Engine::read_at_least` at its receipt's cursor: the receipt must be identical in every
/// field to the one the apply transaction decided, and its rows must be there.
fn engine_seam(
    env: &Env,
    world: &World<SimEvent>,
    client: &Client,
    group: SimGroup,
) -> Result<(), String> {
    drop(group);
    let disk = env.disk.clone();
    let state = ProbeState::new();
    let engine = Engine::open(EngineConfig {
        dir: ENGINE_DIR.to_owned(),
        disks: Box::new(move |_| probe(&disk, &state)),
        clock: Arc::new(world.clock().clone()),
        slots: vec![env.s],
        limits: sp_storage::engine::Limits {
            segment_bytes: 16 * 512,
            ..limits()
        },
        incarnation: world.incarnation() + 1,
        crash: SharedCrash::none(),
        reads: sp_storage::scan::ReadLimits::default(),
        erase_guard: Arc::new(sp_storage::erase_guard::NoGuard),
        on_reply: None,
    })
    .map_err(|e| format!("the engine did not open the recovered group: {e}"))?;
    let scope = env.t.scope();
    for (no, key, value) in &client.writes {
        let Some(want) = client.committed.get(no) else {
            continue;
        };
        let found = engine
            .lookup_receipt(
                &ctx(),
                &scope,
                &request(&env.t, &env.batch(*no, *key, *value)),
            )
            .map_err(|e| format!("batch {no} was decided {want:?} and its lookup failed: {e}"))?;
        if found != *want {
            return Err(format!(
                "batch {no} was decided {want:?} and the engine returns {found:?}"
            ));
        }
        let view = engine
            .read_at_least(&ctx(), &scope, want.cursor)
            .map_err(|e| format!("batch {no}: a read at its cursor failed: {e}"))?;
        let rows = view
            .records(
                env.t.project,
                Signal::Metric,
                &series_key(&env.t, env.s, *key as usize),
            )
            .map_err(|e| format!("batch {no}: the rows of its series: {e}"))?;
        if !rows.iter().any(|row| row.batch == batch_id(*no)) {
            return Err(format!(
                "batch {no} was decided {want:?} and its row is not served"
            ));
        }
    }
    engine
        .close()
        .map_err(|e| format!("the engine did not close: {e}"))
}

/// Runs the plan against a fresh group. With `stop` the process dies at that disk operation (counted from the end of
/// the open); then the disk is power-cycled per `policy`, the group reopens and the recovery is checked. Returns the
/// disk operations the plan used when it ran to its end.
fn run_case(
    seed: u64,
    plan: &[Step],
    stop: Option<u64>,
    policy: CrashPolicy,
) -> Result<u64, String> {
    let env = Env::new(seed);
    let mut world: World<SimEvent> = World::new(Seed(seed), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env
        .open(&world, &state, false)
        .map_err(|e| format!("open: {e}"))?;
    state.reset();
    if let Some(n) = stop {
        state.stop_at(n);
    }
    let mut client = Client::new(Seed(seed));
    for step in plan {
        if state.is_dead() {
            break;
        }
        match step {
            Step::Pump(n) => {
                for _ in 0..*n {
                    if !group.pump(&mut world) {
                        break;
                    }
                    client.harvest(&mut group);
                }
            }
            Step::Read { key } => client.read(&env, &mut group, *key),
            Step::Lookup { of } => {
                let no = client.writes[*of].0;
                client.lookup(&env, &mut group, no);
            }
            Step::Cut => {
                // seals what is applied (the window of the entries since the last cut); it may find nothing to seal, or
                // the group latched, which a later step of the plan meets
                let _ = group.cut_now(&mut world);
            }
            other => client.propose(&env, &mut world, &mut group, other),
        }
        client.harvest(&mut group);
    }
    // the plan is over: let what is in flight finish
    while !state.is_dead() && group.pump(&mut world) {
        client.harvest(&mut group);
    }
    let used = state.ops();
    let died = state.is_dead();
    if !died {
        // before a clean power cycle: every released batch reads back now
        let _ = &mut client;
    }
    drop(group);

    // the power cycle and the restart
    client.history.crash();
    env.disk.with(|d| d.crash(policy));
    world.crash(policy);
    let fresh = ProbeState::new();
    let mut group = env
        .open(&world, &fresh, false)
        .map_err(|e| format!("reopen after {stop:?}: {e}"))?;
    client
        .witness_replayed(&mut group)
        .map_err(|e| format!("stop {stop:?}: {e}"))?;
    let snapshot = client.snapshot(&env, &mut group);
    client.history.recovery(snapshot);
    for key in 0..KEYS {
        client.read(&env, &mut group, key);
    }
    for (no, _, _) in client.writes.clone() {
        client.lookup(&env, &mut group, no);
    }
    check_durable(&client.history).map_err(|c| format!("stop {stop:?}: {c:?}"))?;
    check_linearizable(&client.history, &KvModel).map_err(|c| format!("stop {stop:?}: {c:?}"))?;
    engine_seam(&env, &world, &client, group).map_err(|e| format!("stop {stop:?}: {e}"))?;
    Ok(used)
}

fn crash_sweep(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    let mut rng = world.seed().fork("plan").rng();
    let steps = plan(&mut rng, 14);
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    // the whole plan, to its end: a clean power cycle after it, and the number of operations it takes
    let total = run_case(seed, &steps, None, policy)?;
    // every operation boundary for a small plan, a seeded sample of them otherwise (the first and the last included)
    let points: Vec<u64> = if total <= 160 {
        (1..=total).collect()
    } else {
        let mut v = vec![1, total];
        for _ in 0..80 {
            v.push(1 + rng.below(total));
        }
        v.sort_unstable();
        v.dedup();
        v
    };
    for n in points {
        run_case(seed, &steps, Some(n), policy)?;
    }
    Ok(())
}

// obligation: R11-1, D6-2, D7.1-10, D7.2-2, D7.1-9, I-meta-18 kind=sim suite=group-crash-sim
#[test]
fn a_group_survives_a_crash_at_every_operation_boundary_with_checked_histories() {
    let suite = Suite::new("group-crash-sim", crash_sweep);
    sim::evidence(&suite, 0..16);
}

/// Seven rounds of a write and a cut, and after every second one a replay (a window that makes no row) and a cut: ten
/// cuts, so that the manifest of the generation root is merged twice (Task 1.6b).
fn merge_plan() -> Vec<Step> {
    let mut out = Vec::new();
    for i in 0..7usize {
        out.push(Step::Write {
            key: (i % KEYS as usize) as u32,
            value: 1 + (i as u64 % 3),
        });
        out.push(Step::Pump(12));
        out.push(Step::Cut);
        if i % 2 == 1 {
            out.push(Step::Replay { of: 0 });
            out.push(Step::Pump(12));
            out.push(Step::Cut);
        }
    }
    out
}

fn merge_crash_sweep(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    let mut rng = world.seed().fork("merge plan").rng();
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    let steps = merge_plan();
    let total = run_case(seed, &steps, None, policy)?;
    // a seeded sample of the operation boundaries (the first and the last included)
    let mut points = vec![1, total];
    for _ in 0..60 {
        points.push(1 + rng.below(total));
    }
    points.sort_unstable();
    points.dedup();
    for n in points {
        run_case(seed, &steps, Some(n), policy)?;
    }
    Ok(())
}

// obligation: I-fs-21 kind=sim suite=group-crash-sim
#[test]
fn a_group_that_cuts_ten_times_and_merges_its_manifest_survives_a_crash_at_any_operation() {
    let suite = Suite::new("group-crash-sim", merge_crash_sweep);
    sim::evidence(&suite, 0..16);
}

/// One write (batch `no`, a row of its own) and a cut of it.
fn write_and_cut(
    env: &Env,
    world: &mut World<SimEvent>,
    group: &mut SimGroup,
    no: u64,
) -> Result<sp_storage::cut::CutReport, String> {
    group.propose(
        world,
        no,
        env.meta(group),
        sp_storage::entry::encode_batch(&env.batch(no, (no % 3) as u32, no)),
    );
    group.run(world);
    group
        .cut_now(world)
        .map_err(|e| format!("cut {no}: {e}"))?
        .ok_or_else(|| format!("cut {no}: nothing sealed"))
}

// obligation: I-fs-25
#[test]
fn a_merge_whose_sync_fails_latches_the_domain_and_after_the_acknowledgement_the_next_cut_succeeds()
{
    let env = Env::new(77);
    let mut world: World<SimEvent> = World::new(Seed(77), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env.open(&world, &state, false).expect("open");
    // generation 1 is the creation, the cuts are 2, 3, 4 and 5, and the merge of their four segments is generation 6
    for no in 1..=3 {
        let report = write_and_cut(&env, &mut world, &mut group, no).expect("a cut");
        assert_eq!(report.merge_error, None);
    }
    env.disk
        .with(|d| {
            d.fail_sync_of_next_create(std::path::Path::new(&format!(
                "{DIR}/gen-{:020}/MANIFEST",
                6
            )))
        })
        .expect("arm the merge's manifest sync");
    let report = write_and_cut(&env, &mut world, &mut group, 4).expect("the cut is published");
    assert_eq!(report.generation, 5);
    assert!(report.merge_error.is_some(), "{report:?}");

    // the host reboots, the operator acknowledges, the group opens again
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    let mut group = env
        .open(&world, &ProbeState::new(), true)
        .expect("open after the acknowledgement");
    // generation 6 is burned: the next cut takes a number above it and goes through
    let report =
        write_and_cut(&env, &mut world, &mut group, 5).expect("a cut after the acknowledgement");
    assert!(report.generation > 6, "{report:?}");
    assert_eq!(report.merge_error, None, "{report:?}");
}

// obligation: I-meta-20
#[test]
fn the_receipts_of_batches_past_their_dedup_window_leave_the_table_with_the_cuts() {
    use sp_storage::receipt::identity;
    let env = Env::new(78);
    let mut world: World<SimEvent> = World::new(Seed(78), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env.open(&world, &state, false).expect("open");
    let first = env.batch(1, 1, 7);
    write_and_cut(&env, &mut world, &mut group, 1).expect("a cut");
    let key = identity(&first).expect("an identity");
    assert!(group.lookup(&key).expect("a read").is_some());
    // batches admitted long after the dedup window of the first: its receipt is expired for good
    for no in 2..=4u64 {
        let mut b = env.batch(no, (no % 3) as u32, no);
        b.admitted_ns = ADMITTED + DEDUP + 3 * 86_400_000_000_000 + no;
        b.dedup_until_ns = b.admitted_ns + DEDUP;
        group.propose(
            &mut world,
            no,
            env.meta(&group),
            sp_storage::entry::encode_batch(&b),
        );
        group.run(&mut world);
        group.cut_now(&mut world).expect("a cut");
    }
    assert!(
        group.lookup(&key).expect("a read").is_none(),
        "the receipt of a batch admitted four days past its dedup window is still held"
    );
}

// obligation: I-mut-2
#[test]
fn an_entry_that_breaks_the_routing_or_its_shape_is_an_ordered_rejection_with_its_own_cause() {
    use sp_storage::meta::OutcomeKind;
    // the engine refuses these before they reach a log; a forged proposal does reach it, and apply decides it the same
    // way at its place in the order: the routing is `InvalidRoute`, the shape `InvalidBatch`, and neither is a row
    let env = Env::new(331);
    let mut world: World<SimEvent> = World::new(Seed(331), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = env.open(&world, &state, false).expect("open");
    // a batch that names another slot than the one its records route to
    let mut misrouted = env.batch(1, 0, 1);
    misrouted.slot = slot(SLOT + 1);
    // a metric record that carries a body
    let mut misshapen = env.batch(2, 1, 2);
    misshapen.records[0].payload = sp_model::Payload::Body(vec![1, 2, 3]);
    for (token, forged) in [(1, &misrouted), (2, &misshapen)] {
        group.propose(
            &mut world,
            token,
            env.meta(&group),
            sp_storage::entry::encode_batch(forged),
        );
    }
    group.run(&mut world);
    let kinds: Vec<OutcomeKind> = (1..=2)
        .map(|index| {
            group
                .outcome(index)
                .expect("a read")
                .expect("the entry has an outcome")
                .kind
        })
        .collect();
    assert_eq!(
        kinds,
        [OutcomeKind::InvalidRoute, OutcomeKind::InvalidBatch]
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Milestone order on every trace

fn propose_all(env: &Env, world: &mut World<SimEvent>, group: &mut SimGroup, from: u64, n: u64) {
    for no in from..from + n {
        let payload = sp_storage::entry::encode_batch(&env.batch(no, (no % 3) as u32, no));
        group.propose(world, no, env.meta(group), payload);
    }
}

fn order_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    let mut rng = world.seed().fork("order").rng();
    let n = 12u64;
    let mut proposed = 0u64;
    while proposed < n {
        let burst = 1 + rng.below(3).min(n - proposed - 1);
        propose_all(&env, world, &mut group, 1 + proposed, burst);
        proposed += burst;
        for _ in 0..rng.below(8) {
            group.pump(world);
        }
    }
    group.run(world);
    let replies = group.take_replies();
    if replies.len() != n as usize
        || replies
            .iter()
            .any(|(_, o)| !matches!(o, Outcome::Applied(_)))
    {
        return Err(format!("not every batch was acknowledged: {replies:?}"));
    }
    // the replies come in log order
    if !replies.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(format!("replies out of order: {replies:?}"));
    }
    let trace = group.trace();
    let mut last: BTreeMap<u64, (usize, Milestone)> = BTreeMap::new();
    for (at, (index, milestone)) in trace.iter().enumerate() {
        match last.insert(*index, (at, *milestone)) {
            None if *milestone != Milestone::Proposed => {
                return Err(format!("entry {index} starts at {milestone:?}"));
            }
            Some((_, previous)) if *milestone <= previous => {
                return Err(format!(
                    "entry {index}: {milestone:?} after {previous:?}: persist, commit, apply, publish, release is not the order"
                ));
            }
            _ => {}
        }
    }
    for index in 1..=n {
        match last.get(&index) {
            Some((_, Milestone::Released)) => {}
            other => return Err(format!("entry {index} ended at {other:?}")),
        }
    }
    // each milestone of an entry is reached exactly once
    let mut counts: BTreeMap<(u64, Milestone), usize> = BTreeMap::new();
    for (index, milestone) in &trace {
        *counts.entry((*index, *milestone)).or_default() += 1;
    }
    if counts.values().any(|c| *c != 1) {
        return Err("a milestone was reached twice".to_owned());
    }
    Ok(())
}

// obligation: D7.1-9 kind=sim suite=group-order-sim
#[test]
fn every_trace_orders_persist_commit_apply_publish_release() {
    let suite = Suite::new("group-order-sim", order_suite);
    sim::evidence(&suite, 0..8);
}

// ---------------------------------------------------------------------------------------------------------------
// The pinned race of one dedup identity (row D6-16)

fn identity_race(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    for mirror in [false, true] {
        // the contents A and B of one identity (the batch number 1); `mirror` proposes them the other way round
        let (first, second) = if mirror { (2u64, 1u64) } else { (1u64, 2u64) };
        let env = Env::new(seed);
        let state = ProbeState::new();
        let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
        let payload = |value: u64| sp_storage::entry::encode_batch(&env.batch(1, 0, value));
        group.propose(world, 1, env.meta(&group), payload(first));
        group.propose(world, 2, env.meta(&group), payload(second));
        // apply A; B is certified and still unapplied when the process dies between the two applies
        let mut durable = Vec::new();
        while !durable
            .iter()
            .any(|(t, _, _): &(Option<u64>, u64, sp_storage::apply::EntryOutcome)| *t == Some(1))
        {
            if !group.pump(world) {
                return Err("the first proposal never applied".to_owned());
            }
            durable.extend(group.take_durable());
        }
        if durable.iter().any(|(t, _, _)| *t == Some(2)) {
            return Err(
                "the second proposal applied in the same transaction as the first".to_owned(),
            );
        }
        if group.persisted() < 2 {
            return Err(
                "the second proposal was not certified before the first applied".to_owned(),
            );
        }
        drop(group);
        env.disk.with(|d| d.crash(CrashPolicy::Lose));
        world.crash(CrashPolicy::Lose);
        let fresh = ProbeState::new();
        let mut group = env
            .open(world, &fresh, false)
            .map_err(|e| format!("reopen: {e}"))?;
        let report = group.report().clone();
        if report.meta_applied != 1 || report.replayed_committed != 1 {
            return Err(format!("the second apply was not replayed: {report:?}"));
        }
        // in each order the first applied batch is admitted and the second is a conflict rejection: the receipt read
        // back is the first's, the row is the first's, and nothing was admitted twice
        let receipt = group
            .lookup(&env.receipt_key(1))
            .map_err(|e| e.to_string())?
            .ok_or("the receipt of the applied batch is gone")?;
        if receipt.hash != *hash_of(1, first).as_bytes() || receipt.cursor.index != 1 {
            return Err(format!(
                "the receipt is not the first applied batch's: {receipt:?}"
            ));
        }
        let rows = group
            .handle(env.t.scope())
            .records(env.t.project, Signal::Metric, &series_key(&env.t, env.s, 0))
            .map_err(|e| e.to_string())?;
        if rows.len() != 1
            || rows[0].record.payload != sp_model::Payload::Sample(Value::Count(first))
        {
            return Err(format!(
                "the rows are not the first applied batch's alone: {rows:?}"
            ));
        }
        if group.published() != 2 {
            return Err(format!(
                "the open did not apply up to the certified commit: {}",
                group.published()
            ));
        }
    }
    Ok(())
}

// obligation: D6-16 kind=sim suite=group-order-sim
#[test]
fn racing_proposers_of_one_identity_apply_in_log_order_and_survive_a_crash_between_the_applies() {
    let suite = Suite::new("group-order-sim", identity_race);
    sim::evidence(&suite, 0..8);
}

// ---------------------------------------------------------------------------------------------------------------
// The early-ACK schedule of the TLA+ model, replayed against the real core

struct Allow;

impl ReleaseGate for Allow {
    fn check(&mut self, _token: u64) -> Result<(), Cause> {
        Ok(())
    }
}

fn early_ack(world: &mut World<SimEvent>) -> Result<(), String> {
    let schedule = common::schedule("early_ack");
    let events = schedule
        .get("events")
        .and_then(common::Json::array)
        .ok_or("the schedule has no events")?;
    let seg_size = schedule
        .get("constants")
        .and_then(|c| c.get("SegSize"))
        .and_then(common::Json::int)
        .ok_or("no SegSize")? as u64;
    // the run starts from a freshly created domain: an empty WAL, both frontier slots written and synced
    let mut disk = SimDisk::standalone(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        world.seed().fork("early"),
    );
    let proven = sp_storage::wal::create(
        &mut disk,
        &WalPaths::new("w/early"),
        &CreateParams {
            group: 7,
            generation: 1,
            base_index: 0,
            base_term: 0,
            hard_state: HardState::default(),
        },
    )
    .map_err(|e| format!("create: {e}"))?;
    let mut core = GroupCore::new(
        GroupCoreConfig {
            group: id(7),
            incarnation: world.incarnation(),
            segment_bytes: seg_size * 512,
        },
        &proven,
        0,
    );
    let mut gate = Allow;
    let mut pending: std::collections::VecDeque<sp_storage::wal::Action> = Default::default();
    let (mut skipped, mut replies, mut meta_requests) = (Vec::new(), 0usize, 0usize);
    let mut applied: BTreeMap<String, usize> = BTreeMap::new();
    for (n, event) in events.iter().enumerate() {
        let name = event
            .get("ev")
            .and_then(common::Json::str)
            .ok_or("an event has no name")?;
        let handled = match name {
            "propose" => {
                let actions = core.handle(
                    Event::Proposed {
                        token: 1,
                        payload: vec![0xAB; 100],
                    },
                    &mut gate,
                );
                take(actions, &mut pending, &mut replies, &mut meta_requests);
                true
            }
            "wal_write" | "wal_sync" => {
                let wanted = |a: &sp_storage::wal::Action| match (name, a) {
                    ("wal_write", sp_storage::wal::Action::Write { .. }) => true,
                    ("wal_sync", sp_storage::wal::Action::Sync { .. }) => true,
                    _ => false,
                };
                if pending.front().is_some_and(wanted) {
                    let action = pending.pop_front().expect("an action");
                    let actions = core.handle(
                        Event::Wal(sp_sim::Completion {
                            id: action.id(),
                            result: Ok(()),
                        }),
                        &mut gate,
                    );
                    take(actions, &mut pending, &mut replies, &mut meta_requests);
                    true
                } else {
                    false
                }
            }
            // the core's own steps (commit advance, apply, publish) are not in the file: a metadata commit the core has
            // not asked for is skipped
            _ => false,
        };
        if handled {
            *applied.entry(name.to_owned()).or_default() += 1;
        } else {
            skipped.push(format!("event {n} ({name})"));
        }
    }
    // the boundary the fixture is about: the write and the sync of the frames completed, and still nothing was
    // certified, committed, applied, published or released
    if skipped != ["event 3 (meta_commit)"] || applied.get("wal_sync") != Some(&1) {
        return Err(format!(
            "the key operations were skipped or replayed wrongly: {skipped:?} {applied:?}"
        ));
    }
    if replies != 0 || meta_requests != 0 {
        return Err(format!(
            "a premature release: {replies} replies, {meta_requests} metadata commits"
        ));
    }
    if core.persisted() != 0 || core.commit() != 0 || core.applied() != 0 || core.published() != 0 {
        return Err("a milestone was reached before the frontier was synced".to_owned());
    }
    // hostile feeds the core never asked for: a metadata completion and a publication out of nowhere release nothing
    let fake = sp_sim::CompletionId {
        incarnation: world.incarnation(),
        group: 7,
        generation: 1,
        seq: 99,
        op: 0,
    };
    for event in [
        Event::ApplyCommitted {
            id: fake,
            cut: 1,
            results: Vec::new(),
        },
        Event::ViewPublished { cut: 1 },
    ] {
        take(
            core.handle(event, &mut gate),
            &mut pending,
            &mut replies,
            &mut meta_requests,
        );
    }
    if replies != 0 {
        return Err("a metadata completion nobody asked for released an ACK".to_owned());
    }
    // the control: the same core, with the frontier written and synced, releases exactly after the five milestones
    for expected in ["write_frontier", "sync_frontier"] {
        let action = pending
            .pop_front()
            .ok_or("the core issued no frontier step")?;
        if action.name() != expected {
            return Err(format!(
                "expected {expected}, the core issued {}",
                action.name()
            ));
        }
        let actions = core.handle(
            Event::Wal(sp_sim::Completion {
                id: action.id(),
                result: Ok(()),
            }),
            &mut gate,
        );
        let before = replies;
        take(actions, &mut pending, &mut replies, &mut meta_requests);
        if replies != before {
            return Err("a reply was released with a WAL step".to_owned());
        }
    }
    if core.persisted() != 1 || core.commit() != 0 || meta_requests != 0 || replies != 0 {
        return Err(
            "PR-6: WAL certification alone must not advance commit or start apply".to_owned(),
        );
    }
    let actions = core.handle(Event::CommitAdvanced { term: 1, index: 1 }, &mut gate);
    take(actions, &mut pending, &mut replies, &mut meta_requests);
    if core.persisted() != 1 || core.commit() != 1 || meta_requests != 1 || replies != 0 {
        return Err("the certified entry was not committed and handed to apply".to_owned());
    }
    Ok(())
}

// obligation: D7.1-9 kind=sim suite=group-early-ack-sim
#[test]
fn the_early_ack_schedule_never_releases_before_the_frontier_is_synced() {
    let suite = Suite::new("group-early-ack-sim", early_ack);
    sim::evidence(&suite, 0..4);
}

// ---------------------------------------------------------------------------------------------------------------
// Replay at open

fn replay_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    propose_all(&env, world, &mut group, 1, 5);
    while group.persisted() < 5 {
        if !group.pump(world) {
            return Err("the batches were never certified".to_owned());
        }
    }
    // committed and not applied: the volatile view before the crash holds nothing
    if group.published() != 0 {
        return Err("the metadata worker was faster than the WAL: nothing to replay".to_owned());
    }
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    let mut group = env
        .open(world, &ProbeState::new(), false)
        .map_err(|e| format!("reopen: {e}"))?;
    let report = group.report().clone();
    if report.certified != 5 || report.meta_applied != 0 || report.replayed_committed != 5 {
        return Err(format!(
            "the committed entries were not replayed: {report:?}"
        ));
    }
    // the group serves only once the applied cut reached the certified commit point, and the applied view is the state
    // of that cut
    if group.published() != 5 {
        return Err(format!(
            "the group opened with the view at {}",
            group.published()
        ));
    }
    let handle = group.handle(env.t.scope());
    for no in 1..=5u64 {
        let receipt = group
            .lookup(&env.receipt_key(no))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("the receipt of batch {no} was not rebuilt"))?;
        if receipt.cursor.index != no {
            return Err(format!(
                "batch {no} was applied at {}",
                receipt.cursor.index
            ));
        }
        let rows = handle
            .records(
                env.t.project,
                Signal::Metric,
                &series_key(&env.t, env.s, (no % 3) as usize),
            )
            .map_err(|e| e.to_string())?;
        if !rows.iter().any(|r| r.batch == batch_id(no)) {
            return Err(format!("the rows of batch {no} were not rebuilt"));
        }
    }
    Ok(())
}

// obligation: D7.1-10, R11-1 kind=sim suite=group-replay-sim
#[test]
fn committed_but_unapplied_entries_are_replayed_before_the_group_serves() {
    let suite = Suite::new("group-replay-sim", replay_suite);
    sim::evidence(&suite, 0..8);
}

// ---------------------------------------------------------------------------------------------------------------
// The selector flip of redb (ruling R-20, row I-meta-15)

/// Flips the commit-slot selector (bit 0 of the "god byte", offset 9) of the metadata database.
fn flip_selector(disk: &SharedDisk<SimDisk>) {
    disk.with(|d| {
        let path = std::path::Path::new("w/g09/meta/meta.redb");
        let file = d.open(path).expect("the metadata database");
        let mut byte = [0u8; 1];
        d.read_exact_at(file, 9, &mut byte).expect("the god byte");
        d.write_all_at(file, 9, &[byte[0] ^ 1]).expect("flip");
        d.sync_data(file).expect("sync");
    });
}

fn selector_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    // three cohorts, hence three metadata commits
    propose_all(&env, world, &mut group, 1, 2);
    group.run(world);
    propose_all(&env, world, &mut group, 3, 1);
    group.run(world);
    propose_all(&env, world, &mut group, 4, 2);
    group.run(world);
    if group.take_replies().len() != 5 {
        return Err("not every batch was acknowledged".to_owned());
    }
    let mut client = Client::new(world.seed());
    client.writes = (1..=5).map(|no| (no, (no % 3) as u32, no)).collect();
    let before = client.snapshot(&env, &mut group);
    let view_before = group.published();
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    flip_selector(&env.disk);
    let mut group = env
        .open(world, &ProbeState::new(), false)
        .map_err(|e| format!("reopen after the flip: {e}"))?;
    let report = group.report().clone();
    // the older commit was served without an error, and the open replayed the certified tail beyond it
    if report.meta_applied >= 5 || report.replayed_committed == 0 {
        return Err(format!(
            "the flip did not select an older commit, or nothing was replayed: {report:?}"
        ));
    }
    // (the keys and values of batch `no` are the ones `propose_all` made)
    let after = client.snapshot(&env, &mut group);
    if after.receipts != before.receipts || after.rows != before.rows {
        return Err(format!(
            "the receipts or rows differ after the repair: {before:?} versus {after:?}"
        ));
    }
    if group.published() != view_before {
        return Err("the applied cursor differs after the repair".to_owned());
    }
    Ok(())
}

// obligation: I-meta-15 kind=sim suite=group-selector-sim
#[test]
fn a_flipped_selector_is_repaired_by_replaying_the_certified_tail_on_the_simulator() {
    let suite = Suite::new("group-selector-sim", selector_suite);
    sim::evidence(&suite, 0..4);
}

// ---------------------------------------------------------------------------------------------------------------
// A latch refuses everything

fn latch_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    for target in [
        "w/g09/wal/seg-00000000000000000000",
        "w/g09/wal/frontier",
        "w/g09/meta/meta.redb",
    ] {
        let env = Env::new(world.seed().0);
        let state = ProbeState::new();
        let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
        env.disk
            .with(|d| d.fail_next_sync_data(std::path::Path::new(target)))
            .map_err(|e| format!("arming {target}: {e}"))?;
        propose_all(&env, world, &mut group, 1, 1);
        group.run(world);
        // a persistence failure after the proposal was sent is ambiguous (it may have committed), never not-committed,
        // and the fault says the engine latched
        match group.take_replies().as_slice() {
            [(1, Outcome::Ambiguous(fault))] if fault.latched() && !fault.retryable() => {}
            other => return Err(format!("{target}: the failed batch was answered {other:?}")),
        }
        // from then on every operation of the group refuses
        propose_all(&env, world, &mut group, 2, 1);
        group.run(world);
        match group.take_replies().as_slice() {
            [(2, Outcome::NotCommitted(fault))] if fault.latched() => {}
            other => {
                return Err(format!(
                    "{target}: a proposal after the latch was answered {other:?}"
                ));
            }
        }
        if !group.is_latched() {
            return Err(format!("{target}: the group did not latch"));
        }
        if group.lookup(&env.receipt_key(1)).is_ok() {
            return Err(format!(
                "{target}: a receipt lookup was served on a latched group"
            ));
        }
        if group
            .handle(env.t.scope())
            .records(env.t.project, Signal::Metric, &series_key(&env.t, env.s, 1))
            .is_ok()
        {
            return Err(format!("{target}: a read was served on a latched group"));
        }
        // a restart after the host reboot and the acknowledgement sees all of the old state or all of the new
        drop(group);
        env.disk.with(|d| d.crash(CrashPolicy::Lose));
        world.crash(CrashPolicy::Lose);
        let mut group = env
            .open(world, &ProbeState::new(), true)
            .map_err(|e| format!("{target}: reopen: {e}"))?;
        let receipt = group
            .lookup(&env.receipt_key(1))
            .map_err(|e| e.to_string())?;
        let rows = group
            .handle(env.t.scope())
            .records(env.t.project, Signal::Metric, &series_key(&env.t, env.s, 1))
            .map_err(|e| e.to_string())?;
        if receipt.is_some() != !rows.is_empty() {
            return Err(format!(
                "{target}: a receipt without rows or rows without a receipt"
            ));
        }
    }
    Ok(())
}

// obligation: D7.1-9 kind=sim suite=group-latch-sim
#[test]
fn a_sync_failure_latches_the_group_and_every_operation_refuses() {
    let suite = Suite::new("group-latch-sim", latch_suite);
    sim::evidence(&suite, 0..8);
}

/// The interleaving of the release gate: the metadata commit returned, the domain latches (a newer failure of another
/// member), and only then does the owner handle the success. The reply must not be released as applied.
fn release_gate_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    group.latch_after_next_apply();
    propose_all(&env, world, &mut group, 1, 1);
    group.run(world);
    match group.take_replies().as_slice() {
        [(1, Outcome::Ambiguous(fault))] if fault.latched() && !fault.retryable() => Ok(()),
        other => Err(format!(
            "a reply was released after the domain latched: {other:?}"
        )),
    }
}

// obligation: D7.1-9 kind=sim suite=group-latch-sim
#[test]
fn a_reply_is_never_released_as_applied_after_the_domain_latched() {
    let suite = Suite::new("group-latch-sim", release_gate_suite);
    sim::evidence(&suite, 0..8);
}

// The release check of the owner step refuses an operation whose scope is not the one that proposed it for the
// organization, the source and the project of the operation: it is applied (the log decided it) and answered
// `Ambiguous` with `forbidden` (found by `cargo-mutants`, Task 1.9 Step 4).
// obligation: I-mut-4
#[test]
fn a_reply_is_released_only_for_a_scope_that_is_the_operations_own_in_org_source_and_project() {
    let env = Env::new(731);
    let mut world: World<SimEvent> = World::new(Seed(731), WorldConfig::default());
    let mut group = env.open(&world, &ProbeState::new(), false).expect("open");
    let stranger = id(0x55);
    let own = env.meta(&group);
    let cases = [
        (1, "its own scope", own.clone(), true),
        (
            2,
            "a scope of another organization",
            OpMeta {
                org: stranger,
                ..own.clone()
            },
            false,
        ),
        (
            3,
            "a scope of another source",
            OpMeta {
                source: stranger,
                ..own.clone()
            },
            false,
        ),
        (
            4,
            "a scope with no grant on the project",
            OpMeta {
                scope: env.t.scope_without_grant(),
                ..own.clone()
            },
            false,
        ),
        (
            5,
            "a scope with its grants on another project",
            OpMeta {
                project: stranger,
                ..own.clone()
            },
            false,
        ),
    ];
    for (no, _, meta, _) in &cases {
        let payload = sp_storage::entry::encode_batch(&env.batch(*no, (*no % 3) as u32, *no));
        group.propose(&mut world, *no, meta.clone(), payload);
    }
    group.run(&mut world);
    let replies = group.take_replies();
    for (no, what, _, released) in &cases {
        let reply = replies
            .iter()
            .find(|(token, _)| token == no)
            .unwrap_or_else(|| panic!("{what}: no reply"));
        match (&reply.1, released) {
            (Outcome::Applied(_), true) => {}
            (Outcome::Ambiguous(fault), false) => {
                assert_eq!(fault.code(), Code::Forbidden, "{what}");
            }
            (other, _) => panic!("{what}: answered {other:?}"),
        }
    }
}

/// A batch identity reused after its dedup window is a new batch; a crash after both are certified (and one or both
/// unapplied) must reopen, applying each entry against the dedup window as of its own admission time.
fn reuse_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    let first = env.batch(1, 1, 7);
    let mut reuse = env.batch(1, 1, 9);
    reuse.records[0].time_ns += 1;
    let late = group_support::ADMITTED + group_support::DEDUP + 24 * 3600 * 1_000_000_000;
    reuse.admitted_ns = late;
    reuse.dedup_until_ns = late + group_support::DEDUP;
    for r in &mut reuse.records {
        r.admitted_ns = late;
        r.retain_until_ns = late + group_support::DEDUP;
    }
    for (token, b) in [(1u64, &first), (2, &reuse)] {
        group.propose(
            world,
            token,
            env.meta(&group),
            sp_storage::entry::encode_batch(b),
        );
    }
    if world.seed().0.is_multiple_of(2) {
        // both applied before the crash: the open re-derives them against the store (the verify path)
        group.run(world);
        if group.published() != 2 {
            return Err("the batches were not applied".to_owned());
        }
    } else {
        // certified, not applied: the crash finds committed entries (the commit path)
        while group.persisted() < 2 {
            if !group.pump(world) {
                return Err("the batches were never certified".to_owned());
            }
        }
    }
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    let mut group = env
        .open(world, &ProbeState::new(), false)
        .map_err(|e| format!("a group holding a reused identity did not reopen: {e}"))?;
    let receipt = group
        .lookup(&env.receipt_key(1))
        .map_err(|e| e.to_string())?
        .ok_or("the receipt of the reused identity is gone")?;
    if receipt.cursor.index != 2 || receipt.hash != *reuse.hash.as_bytes() {
        return Err(format!(
            "the reuse is not the receipt of the identity: {receipt:?}"
        ));
    }
    let rows = group
        .handle(env.t.scope())
        .records(env.t.project, Signal::Metric, &series_key(&env.t, env.s, 1))
        .map_err(|e| e.to_string())?;
    if rows.len() != 2 {
        return Err(format!(
            "both admissions must be readable, found {}",
            rows.len()
        ));
    }
    Ok(())
}

// obligation: D7.1-10 kind=sim suite=group-replay-sim
#[test]
fn a_reused_batch_identity_after_its_dedup_window_is_replayed_by_the_open_against_each_entrys_own_window()
 {
    let suite = Suite::new("group-replay-sim", reuse_suite);
    sim::evidence(&suite, 0..8);
}

/// The identity of a batch reused after its dedup window, as `reuse_suite` makes it.
fn reused(env: &Env) -> NormalizedBatch {
    let mut reuse = env.batch(1, 1, 9);
    reuse.records[0].time_ns += 1;
    let late = group_support::ADMITTED + group_support::DEDUP + 24 * 3600 * 1_000_000_000;
    reuse.admitted_ns = late;
    reuse.dedup_until_ns = late + group_support::DEDUP;
    for r in &mut reuse.records {
        r.admitted_ns = late;
        r.retain_until_ns = late + group_support::DEDUP;
    }
    reuse
}

/// The apply transaction that commits a cut also holds the terminal outcome of every entry in it, so a reopen serves
/// each entry with the outcome that transaction made durable and decides nothing again. The entries are decided in a
/// state later commands change: the first batch is sealed by a cut, the second entry is a replay of it (the original
/// receipt) or the same identity with other content in another series (an ordered rejection), and the third reuses the
/// identity after its dedup window. Judged by the receipt the third entry leaves behind, the second would be a fresh
/// admission: only what the first life stored says what it was. The crash comes right after the commit of the entries,
/// or while they are certified and not yet applied.
fn outcome_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    let replay = seed.is_multiple_of(2);
    let applied_before = (seed / 2).is_multiple_of(2);
    let env = Env::new(seed);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    let first = env.batch(1, 1, 7);
    let second = if replay {
        first.clone()
    } else {
        env.batch(1, 2, 8)
    };
    let reuse = reused(&env);
    group.propose(
        world,
        1,
        env.meta(&group),
        sp_storage::entry::encode_batch(&first),
    );
    group.run(world);
    if group.cut_now(world).map_err(|e| e.to_string())?.is_none() {
        return Err("the first batch was not sealed".to_owned());
    }
    for (token, b) in [(2u64, &second), (3, &reuse)] {
        group.propose(
            world,
            token,
            env.meta(&group),
            sp_storage::entry::encode_batch(b),
        );
    }
    if applied_before {
        group.run(world);
    } else {
        while group.persisted() < 3 {
            if !group.pump(world) {
                return Err("the entries were never certified".to_owned());
            }
        }
    }
    let live: BTreeMap<u64, EntryOutcome> = group
        .take_durable()
        .into_iter()
        .map(|(_, index, outcome)| (index, outcome))
        .collect();
    let Some(EntryOutcome::Admitted(original)) = live.get(&1).cloned() else {
        return Err(format!("the first batch was not admitted: {live:?}"));
    };
    // what the spec says each entry is: a replay answers the original receipt, a changed content is a conflict, the
    // reuse is a new admission of the identity
    let want = |index: u64| -> Option<EntryOutcome> {
        match index {
            2 if replay => Some(EntryOutcome::Admitted(original)),
            2 => Some(EntryOutcome::Rejected(Cause::Conflict)),
            _ => None,
        }
    };
    if applied_before && live.get(&2) != want(2).as_ref() {
        return Err(format!(
            "the second entry was decided {:?} in the first life",
            live.get(&2)
        ));
    }
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    let mut group = env
        .open(world, &ProbeState::new(), false)
        .map_err(|e| format!("reopen: {e}"))?;
    if group.report().sealed_cut != 1 {
        return Err(format!("the cut was lost: {:?}", group.report()));
    }
    let served: BTreeMap<u64, EntryOutcome> = group
        .take_durable()
        .into_iter()
        .map(|(_, index, outcome)| (index, outcome))
        .collect();
    if served.keys().copied().collect::<Vec<_>>() != [2, 3] {
        return Err(format!(
            "the open served the entries above the cut, not these: {served:?}"
        ));
    }
    if served.get(&2) != want(2).as_ref() {
        return Err(format!(
            "the second entry is served {:?} after the crash, not {:?}",
            served.get(&2),
            want(2)
        ));
    }
    match served.get(&3) {
        Some(EntryOutcome::Admitted(r))
            if r.cursor.index == 3
                && r.hash == reuse.hash
                && r.dedup_until_ns == reuse.dedup_until_ns => {}
        other => return Err(format!("the reuse is served {other:?}")),
    }
    let durable_above_cut: BTreeMap<u64, EntryOutcome> =
        live.into_iter().filter(|(index, _)| *index > 1).collect();
    if applied_before && served != durable_above_cut {
        return Err("the open served other outcomes than the transaction made durable".to_owned());
    }
    // the state those outcomes leave: the receipt is the reuse's, and a rejected batch left no row
    let receipt = group
        .lookup(&env.receipt_key(1))
        .map_err(|e| e.to_string())?
        .ok_or("the receipt of the identity is gone")?;
    if receipt.cursor.index != 3 || receipt.hash != *reuse.hash.as_bytes() {
        return Err(format!("the receipt is not the reuse's: {receipt:?}"));
    }
    let handle = group.handle(env.t.scope());
    let rows = |key: usize| {
        handle
            .records(
                env.t.project,
                Signal::Metric,
                &series_key(&env.t, env.s, key),
            )
            .map_err(|e| e.to_string())
    };
    let first_series = rows(1)?;
    if first_series.len() != 2 {
        return Err(format!(
            "the first and the reused batch must be readable, found {} rows",
            first_series.len()
        ));
    }
    if !replay && !rows(2)?.is_empty() {
        return Err("a rejected batch has a row in its series after the recovery".to_owned());
    }
    Ok(())
}

// obligation: I-meta-18, D7.1-10, D6-16 kind=sim suite=group-replay-sim
#[test]
fn an_entry_decided_before_a_crash_is_served_with_its_own_outcome_after_a_cut_and_a_reuse_of_its_identity()
 {
    let suite = Suite::new("group-replay-sim", outcome_suite);
    sim::evidence(&suite, 0..8);
}

/// The outcomes the apply transactions store are the window's: every entry of a cohort has one (admitted, replay,
/// rejection, each with its frame and the records that became rows) from the transaction that applied it, and the cut
/// that seals the entries removes theirs, so the table is bounded by the window; a reopen serves only the entries above
/// the cut.
fn prune_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    use sp_storage::meta::OutcomeKind;
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env.open(world, &state, false).map_err(|e| e.to_string())?;
    let first = env.batch(1, 1, 7);
    let batches = [
        first.clone(),
        // a replay of the first, a conflict with it (another content under its identity) and an unrelated batch
        first,
        env.batch(1, 2, 8),
        env.batch(2, 0, 5),
    ];
    for (at, b) in batches.iter().enumerate() {
        group.propose(
            world,
            1 + at as u64,
            env.meta(&group),
            sp_storage::entry::encode_batch(b),
        );
    }
    group.run(world);
    let want = [
        (1u64, OutcomeKind::Admitted),
        (2, OutcomeKind::Replayed),
        (3, OutcomeKind::Conflict),
        (4, OutcomeKind::Admitted),
    ];
    for (index, kind) in want {
        let Some(stored) = group.outcome(index).map_err(|e| e.to_string())? else {
            return Err(format!("entry {index} has no stored outcome"));
        };
        if stored.kind != kind || stored.term != 1 {
            return Err(format!("entry {index} is stored as {stored:?}"));
        }
        // the records that became rows: the one record of an admitted batch, none of the others
        if stored.has_row(0) != (kind == OutcomeKind::Admitted) || stored.has_row_from(1) {
            return Err(format!("entry {index} has the wrong rows: {stored:?}"));
        }
        if stored.receipt.is_some() != kind.answers_with_receipt() {
            return Err(format!("entry {index} holds the wrong receipt: {stored:?}"));
        }
    }
    if group.outcome(5).map_err(|e| e.to_string())?.is_some() {
        return Err("an entry nobody proposed has an outcome".to_owned());
    }
    // the cut seals entries 1 to 4: their outcomes go with it
    let report = group
        .cut_now(world)
        .map_err(|e| e.to_string())?
        .ok_or("nothing was sealed")?;
    if report.cut != 4 {
        return Err(format!("the cut sealed through {}", report.cut));
    }
    for index in 1..=4 {
        if group.outcome(index).map_err(|e| e.to_string())?.is_some() {
            return Err(format!("the outcome of sealed entry {index} was kept"));
        }
    }
    group.propose(
        world,
        5,
        env.meta(&group),
        sp_storage::entry::encode_batch(&env.batch(3, 1, 9)),
    );
    group.run(world);
    if group.outcome(5).map_err(|e| e.to_string())?.map(|o| o.kind) != Some(OutcomeKind::Admitted) {
        return Err("the entry after the cut has no outcome".to_owned());
    }
    // a restart serves the entries above the cut from their outcomes, and only those
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    let mut group = env
        .open(world, &ProbeState::new(), false)
        .map_err(|e| format!("reopen: {e}"))?;
    let served: Vec<u64> = group
        .take_durable()
        .into_iter()
        .map(|(_, i, _)| i)
        .collect();
    if served != [5] || group.report().replayed_verified != 1 {
        return Err(format!(
            "the open served {served:?}, not the entry above the cut: {:?}",
            group.report()
        ));
    }
    for index in 1..=4 {
        if group.outcome(index).map_err(|e| e.to_string())?.is_some() {
            return Err(format!("the outcome of sealed entry {index} is back"));
        }
    }
    Ok(())
}

// obligation: I-meta-18 kind=sim suite=group-replay-sim
#[test]
fn the_outcomes_held_are_the_windows_and_the_cut_that_seals_the_entries_removes_them() {
    let suite = Suite::new("group-replay-sim", prune_suite);
    sim::evidence(&suite, 0..8);
}

/// Review finding O81-1 of Task 1.6, fixed by Task 1.6b: a run of entries that make no row (replays, conflicts, invalid
/// batches and admissions whose samples all collapse into stored ones) used to leave the cut with nothing to seal, so
/// no generation was published and the outcomes of those entries piled up in the metadata store for ever. The cut
/// advances the seal for such a window too (a generation without segment files), and the outcomes go with it.
fn rowless_suite(world: &mut World<SimEvent>) -> Result<(), String> {
    const EVERY: u64 = 8;
    const CHUNK: u64 = 5;
    const ENTRIES: u64 = 61;
    let env = Env::new(world.seed().0);
    let state = ProbeState::new();
    let mut group = env
        .open_cutting(world, &state, false, EVERY)
        .map_err(|e| e.to_string())?;
    // entry 1 admits the only row of the run, and a cut seals it
    let first = env.batch(1, 1, 7);
    group.propose(
        world,
        1,
        env.meta(&group),
        sp_storage::entry::encode_batch(&first),
    );
    group.run(world);
    group
        .cut_now(world)
        .map_err(|e| e.to_string())?
        .ok_or("the first row was not sealed")?;
    // entries 2 to 61 make no row: a replay of the first, a conflict with it, an invalid batch (no record) and a new
    // batch whose only sample is the one already stored
    let mut index = 1u64;
    while index < ENTRIES {
        for _ in 0..CHUNK.min(ENTRIES - index) {
            index += 1;
            let b = match index % 4 {
                0 => first.clone(),
                1 => env.batch(1, 2, 8),
                2 => batch(&env.t, env.s, 500 + index, 0, vec![]),
                _ => batch(&env.t, env.s, 500 + index, 3, first.records.clone()),
            };
            group.propose(
                world,
                index,
                env.meta(&group),
                sp_storage::entry::encode_batch(&b),
            );
        }
        group.run(world);
    }
    // the table holds the entries above the last cut and no others: at most the cadence and the cohort of the last
    // cut, wherever the staggered schedule fell
    let mut held = 0u64;
    for entry in 1..=ENTRIES {
        if group.outcome(entry).map_err(|e| e.to_string())?.is_some() {
            held += 1;
            if entry + EVERY + CHUNK <= ENTRIES {
                return Err(format!(
                    "the outcome of entry {entry} is still held, {} entries behind the newest",
                    ENTRIES - entry
                ));
            }
        }
    }
    if held > EVERY + CHUNK {
        return Err(format!("{held} outcomes are held, the cadence is {EVERY}"));
    }
    // the seal advanced through generations of their own: a restart finds the cut and serves only the rest
    drop(group);
    env.disk.with(|d| d.crash(CrashPolicy::Lose));
    world.crash(CrashPolicy::Lose);
    let group = env
        .open_cutting(world, &ProbeState::new(), false, EVERY)
        .map_err(|e| format!("reopen: {e}"))?;
    let report = group.report();
    if report.sealed_cut + EVERY + CHUNK < ENTRIES {
        return Err(format!(
            "the seal stayed at {}: {report:?}",
            report.sealed_cut
        ));
    }
    Ok(())
}

// obligation: I-meta-19 kind=sim suite=group-replay-sim
#[test]
fn a_rowless_workload_still_cuts_and_keeps_outcome_table_bounded() {
    let suite = Suite::new("group-replay-sim", rowless_suite);
    sim::evidence(&suite, 0..8);
}

// ---------------------------------------------------------------------------------------------------------------
// Process kill, with a parent-side witness of the reply

/// The crash child of the process-kill tests, and the plan both sides know: eight one-sample batches, one at a time.
mod kill {
    use super::*;
    #[cfg(target_os = "linux")]
    use sp_durablefs::{HookCrash, LinuxDisk, child_scenario, report_result};
    #[cfg(target_os = "linux")]
    use sp_storage::store::{GroupStore, OpenReport, Opened, StoreConfig, group_id};

    pub const BATCHES: u64 = 8;

    /// The batch with this number: series `no % 3` of the slot, a counter equal to the number.
    pub fn plan_batch(no: u64) -> NormalizedBatch {
        one(
            &Tenant::new(),
            slot(SLOT),
            no,
            (no % 3) as usize,
            no as i64,
            no,
        )
    }

    /// A receipt as one token of a witness line: every field of it (the hex of its `Debug` text), so that a restart is
    /// compared to the whole receipt the parent saw, not to its cursor.
    pub fn wire(r: &Receipt) -> String {
        format!("{r:?}")
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The entries of the recovery plan: the batch, a cut, the same identity with changed content (an ordered
    /// rejection, entry 2), the identity reused after its dedup window (entry 3), and three more batches.
    pub const REC_ENTRIES: u64 = 6;

    /// The identity of `plan_batch(1)` with changed content in another series.
    pub fn conflict_batch() -> NormalizedBatch {
        one(&Tenant::new(), slot(SLOT), 1, 2, 7, 77)
    }

    /// The batch of entry `index` of the recovery plan.
    pub fn rec_batch(index: u64) -> NormalizedBatch {
        match index {
            1 => plan_batch(1),
            2 => conflict_batch(),
            3 => reuse_batch(),
            n => plan_batch(n - 2),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn engine(
        root: &str,
        crash: SharedCrash,
        witness: bool,
        incarnation: u64,
    ) -> std::sync::Arc<Engine<LinuxDisk>> {
        let root = root.to_owned();
        let on_reply: Option<std::sync::Arc<dyn Fn(&Receipt) + Send + Sync>> = if witness {
            Some(std::sync::Arc::new(|r: &Receipt| {
                // the witness: printed, and flushed by the line buffer of the pipe, before the reply is returned. The
                // leading newline ends the half-written line of the test harness (`test <name> ... `), which the first
                // witness would otherwise be glued to
                println!(
                    "\nACK {} {} {}",
                    batch_no_of(r.batch_id),
                    r.cursor.index,
                    wire(r)
                );
            }))
        } else {
            None
        };
        Engine::open(EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| {
                LinuxDisk::new(&root).expect("a disk on the scratch directory")
            }),
            // the batches carry their admission time (ADMITTED, a fixed instant): their dedup and retention deadlines
            // are judged against a clock that stands there, so a receipt is alive when the fresh process looks it up
            clock: super::clock(),
            slots: vec![slot(SLOT)],
            limits: limits(),
            incarnation,
            crash,
            reads: sp_storage::scan::ReadLimits::default(),
            erase_guard: std::sync::Arc::new(sp_storage::erase_guard::NoGuard),
            on_reply,
        })
        .unwrap_or_else(|e| panic!("open: {e}"))
    }

    #[cfg(target_os = "linux")]
    fn blocked_run(root: &str, point: &str, occurrence: usize) -> String {
        let hook = HookCrash::at_occurrence(point, occurrence, std::io::stdout());
        let engine = engine(root, SharedCrash::new(hook), true, 1);
        let t = Tenant::new();
        for no in 1..=BATCHES {
            applied(engine.append(&ctx(), &t.scope(), &plan_batch(no)));
        }
        format!("the plan ended before {point} #{occurrence}")
    }

    /// The batch of `plan_batch(1)`'s identity reused after its dedup window: admitted a day past the window, other
    /// content.
    pub fn reuse_batch() -> NormalizedBatch {
        let mut b = one(&Tenant::new(), slot(SLOT), 1, 1, 100, 9);
        let late = ADMITTED + DEDUP + 24 * 3600 * 1_000_000_000;
        b.admitted_ns = late;
        b.dedup_until_ns = late + DEDUP;
        for record in &mut b.records {
            record.admitted_ns = late;
            record.retain_until_ns = late + DEDUP;
        }
        b
    }

    /// Appends a batch, the reuse of its identity after the window, and more, killed at `point`.
    #[cfg(target_os = "linux")]
    fn blocked_reuse_run(root: &str, point: &str, occurrence: usize) -> String {
        let hook = HookCrash::at_occurrence(point, occurrence, std::io::stdout());
        let engine = engine(root, SharedCrash::new(hook), true, 1);
        let t = Tenant::new();
        applied(engine.append(&ctx(), &t.scope(), &plan_batch(1)));
        applied(engine.append(&ctx(), &t.scope(), &reuse_batch()));
        for no in 2..=BATCHES {
            applied(engine.append(&ctx(), &t.scope(), &plan_batch(no)));
        }
        format!("the plan ended before {point} #{occurrence}")
    }

    /// A fresh process opens the group (it must) and reads the reuse's receipt with the cursor it was acknowledged at.
    #[cfg(target_os = "linux")]
    fn check_reuse(root: &str, cursor: &str) -> String {
        let engine = engine(root, SharedCrash::none(), false, 2);
        let t = Tenant::new();
        let b = reuse_batch();
        match engine.lookup_receipt(&ctx(), &t.scope(), &request(&t, &b)) {
            Ok(found) if found.cursor.index.to_string() == cursor && found.hash == b.hash => {}
            other => {
                return format!(
                    "error: the reuse reads back as {other:?}, acknowledged at {cursor}"
                );
            }
        }
        let _ = engine.close();
        "ok".to_owned()
    }

    /// A fresh process: every acknowledged receipt reads back with its original cursor; the group serves again.
    #[cfg(target_os = "linux")]
    fn check(root: &str, acked: &str) -> String {
        let engine = engine(root, SharedCrash::none(), false, 2);
        let t = Tenant::new();
        let mut checked = 0;
        for triple in acked.split(',').filter(|p| !p.is_empty()) {
            let mut fields = triple.split(':');
            let (no, index, text) = (
                fields.next().expect("no"),
                fields.next().expect("index"),
                fields.next().expect("receipt"),
            );
            let (no, index): (u64, u64) = (no.parse().expect("no"), index.parse().expect("index"));
            let b = plan_batch(no);
            let found = match engine.lookup_receipt(&ctx(), &t.scope(), &request(&t, &b)) {
                Ok(found) => found,
                Err(e) => return format!("error: batch {no} was acknowledged and is gone: {e}"),
            };
            if found.cursor.index != index || wire(&found) != text {
                return format!(
                    "error: batch {no} was acknowledged at {index} as {text}, it reads back as {found:?}"
                );
            }
            // and a retry returns the original receipt, not a new one
            match engine.append(&ctx(), &t.scope(), &b) {
                Outcome::Applied(again) if again == found => {}
                other => return format!("error: the replay of batch {no} gave {other:?}"),
            }
            checked += 1;
        }
        // it serves: a new batch is acknowledged
        match engine.append(&ctx(), &t.scope(), &plan_batch(100)) {
            Outcome::Applied(_) => {}
            other => return format!("error: a new batch after the restart gave {other:?}"),
        }
        let _ = engine.close();
        format!("ok {checked}")
    }

    /// The plan of the recovery witnesses: batch 1, a cut, the rejected change of its content (printed `REJ 2` when its
    /// reply came back), the reuse of the identity, and more batches; killed at `point`.
    #[cfg(target_os = "linux")]
    fn blocked_rec_run(root: &str, point: &str, occurrence: usize) -> String {
        let hook = HookCrash::at_occurrence(point, occurrence, std::io::stdout());
        let engine = engine(root, SharedCrash::new(hook), true, 1);
        let t = Tenant::new();
        applied(engine.append(&ctx(), &t.scope(), &rec_batch(1)));
        // the cut seals entry 1: what the later entries are decided against is no longer in the window
        if let Err(e) = engine.cut_now(&ctx(), slot(SLOT)) {
            panic!("the cut failed: {e}");
        }
        match engine.append(&ctx(), &t.scope(), &rec_batch(2)) {
            Outcome::AppliedRejected(fault) if fault.code() == Code::Conflict => {
                println!("\nREJ 2");
            }
            other => panic!("the changed content was answered {other:?}"),
        }
        for index in 3..=REC_ENTRIES {
            applied(engine.append(&ctx(), &t.scope(), &rec_batch(index)));
        }
        format!("the plan ended before {point} #{occurrence}")
    }

    /// Opens the group of the dead process in this one, the way the engine does, and returns what the open did and the
    /// terminal outcomes it served: the entries above the cut of the live generation.
    #[cfg(target_os = "linux")]
    fn recovered(root: &str) -> Result<(OpenReport, Vec<(u64, EntryOutcome)>), String> {
        let disk =
            LinuxDisk::new(root).map_err(|e| format!("a disk on the scratch directory: {e:?}"))?;
        let path = "data/g09";
        let domain = sp_durablefs::Domain::open(disk, path)
            .map_err(|_| "the domain did not open".to_owned())?;
        let config = StoreConfig {
            slot: slot(SLOT),
            group: group_id(slot(SLOT)),
            incarnation: 2,
            segment_bytes: limits().segment_bytes,
            domain: path.to_owned(),
        };
        let answer = {
            let Opened {
                meta,
                report,
                replayed,
                wal: _wal,
                source: _source,
                ..
            } = GroupStore::open(domain.disk(), &config, SharedCrash::none(), None)
                .map_err(|e| format!("the group did not open: {e}"))?;
            meta.close().map_err(|e| format!("the close: {e}"))?;
            (report, replayed)
        };
        drop(domain);
        Ok(answer)
    }

    /// A fresh process after the kill of the recovery plan: the open serves every entry the parent saw decided (a reply
    /// received, a rejection received) with the very outcome, receipt included, and the public engine returns the
    /// receipts as acknowledged, answers the changed content with the same rejection and serves again.
    #[cfg(target_os = "linux")]
    fn check_rec(root: &str, acked: &str, rejected: &str) -> String {
        let (report, replayed) = match recovered(root) {
            Ok(answer) => answer,
            Err(e) => return format!("error: {e}"),
        };
        let served: BTreeMap<u64, EntryOutcome> = replayed.into_iter().collect();
        let pairs: Vec<(u64, &str)> = acked
            .split(',')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (index, text) = p.split_once(':').expect("index:receipt");
                (index.parse().expect("index"), text)
            })
            .collect();
        for (index, text) in &pairs {
            if *index <= report.sealed_cut {
                continue;
            }
            match served.get(index) {
                Some(EntryOutcome::Admitted(r)) if wire(r) == *text => {}
                other => {
                    return format!(
                        "error: entry {index} was acknowledged as {text} and the open serves {other:?}"
                    );
                }
            }
        }
        let rejected: Vec<u64> = rejected
            .split(',')
            .filter(|p| !p.is_empty())
            .map(|p| p.parse().expect("index"))
            .collect();
        for index in &rejected {
            if *index > report.sealed_cut
                && served.get(index) != Some(&EntryOutcome::Rejected(Cause::Conflict))
            {
                return format!(
                    "error: entry {index} was rejected as a conflict and the open serves {:?}",
                    served.get(index)
                );
            }
        }
        let engine = engine(root, SharedCrash::none(), false, 3);
        let t = Tenant::new();
        // the identity's receipt is the reuse's once the reuse is in the log, acknowledged or not: the open applied it
        let reused = report.certified >= 3;
        let mut checked = 0;
        for (index, text) in &pairs {
            // the original receipt of the first batch is replaced by the reuse of its identity (a legal replacement)
            if *index == 1 && reused {
                continue;
            }
            let b = rec_batch(*index);
            let found = match engine.lookup_receipt(&ctx(), &t.scope(), &request(&t, &b)) {
                Ok(found) => found,
                Err(e) => return format!("error: entry {index} was acknowledged and is gone: {e}"),
            };
            if found.cursor.index != *index || wire(&found) != *text {
                return format!(
                    "error: entry {index} was acknowledged as {text}, it reads back as {found:?}"
                );
            }
            match engine.append(&ctx(), &t.scope(), &b) {
                Outcome::Applied(again) if again == found => {}
                other => return format!("error: the replay of entry {index} gave {other:?}"),
            }
            checked += 1;
        }
        if !rejected.is_empty() {
            match engine.append(&ctx(), &t.scope(), &conflict_batch()) {
                Outcome::AppliedRejected(fault) if fault.code() == Code::Conflict => {}
                other => return format!("error: the changed content was answered {other:?}"),
            }
        }
        // (not batch 100: its series and time are the reuse's, with another value)
        match engine.append(&ctx(), &t.scope(), &plan_batch(101)) {
            Outcome::Applied(_) => {}
            other => return format!("error: a new batch after the restart gave {other:?}"),
        }
        let _ = engine.close();
        format!("ok {checked}")
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["kill", root, point, occurrence] => {
                panic!(
                    "{}",
                    blocked_run(root, point, occurrence.parse().expect("occurrence"))
                );
            }
            ["killreuse", root, point, occurrence] => {
                panic!(
                    "{}",
                    blocked_reuse_run(root, point, occurrence.parse().expect("occurrence"))
                );
            }
            ["checkreuse", root, cursor] => report_result(&check_reuse(root, cursor)),
            ["killrec", root, point, occurrence] => {
                panic!(
                    "{}",
                    blocked_rec_run(root, point, occurrence.parse().expect("occurrence"))
                );
            }
            ["checkrec", root, acked, rejected] => report_result(&check_rec(root, acked, rejected)),
            ["check", root, acked] => report_result(&check(root, acked)),
            _ => panic!("unknown crash-child scenario {scenario:?}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "the process-kill children run on Linux only"
        );
    }
}

/// The crash child: the test binary re-executes itself and runs only this test, with the scenario in the environment.
#[test]
#[ignore = "the crash child of the process-kill tests, run by KillHarness"]
fn group_kill_child_entry() {
    kill::run_from_env();
}

#[cfg(target_os = "linux")]
fn kill_run(
    point: &str,
    occurrence: usize,
    rep: usize,
) -> (Vec<(u64, u64, String)>, String, std::path::PathBuf) {
    use sp_durablefs::KillHarness;
    let harness = KillHarness::reexec("group_kill_child_entry").expect("the test binary path");
    let root = common::scratch(&format!("kill-{point}-{occurrence}-{rep}"));
    let root_str = root.to_str().expect("a UTF-8 scratch path").to_owned();
    let seen = harness
        .kill_at_seen(
            &["kill", &root_str, point, &occurrence.to_string()].join("|"),
            point,
        )
        .unwrap_or_else(|e| panic!("{point} #{occurrence}: {e}"));
    // the parent-side witness: the replies the child had sent when it was killed
    let acks: Vec<(u64, u64, String)> = seen
        .iter()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("ACK ")?;
            let mut fields = rest.split(' ');
            let (no, index, text) = (fields.next()?, fields.next()?, fields.next()?);
            Some((no.parse().ok()?, index.parse().ok()?, text.to_owned()))
        })
        .collect();
    (acks, root_str, root)
}

#[cfg(target_os = "linux")]
fn restart_check(root: &str, acks: &[(u64, u64, String)]) -> String {
    use sp_durablefs::KillHarness;
    let harness = KillHarness::reexec("group_kill_child_entry").expect("the test binary path");
    let acked: Vec<String> = acks
        .iter()
        .map(|(no, index, text)| format!("{no}:{index}:{text}"))
        .collect();
    harness
        .run(&["check", root, &acked.join(",")].join("|"))
        .unwrap_or_else(|e| panic!("the fresh process failed: {e}"))
}

// obligation: R11-1, D7.1-9 kind=process-kill suite=group-kill
#[test]
fn an_observed_ack_reads_back_with_its_original_receipt_after_restart() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        for rep in 0..2usize {
            for point in [
                "wal_synced",
                "meta_committed",
                "view_published",
                "reply_sent",
            ] {
                for occurrence in [1usize, 2, 3, 5, 8] {
                    let (acks, root, dir) = kill_run(point, occurrence, rep);
                    // the reply of the batch in flight is sent at `reply_sent` and not before: the witness counts it
                    let expected = if point == "reply_sent" {
                        occurrence
                    } else {
                        occurrence - 1
                    };
                    assert_eq!(
                        acks.len(),
                        expected,
                        "{point} #{occurrence}: the replies seen were {acks:?}"
                    );
                    let answer = restart_check(&root, &acks);
                    assert!(
                        answer.starts_with("ok "),
                        "{point} #{occurrence}: after the restart: {answer}"
                    );
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
        }
    }
}

// obligation: D7.1-9 kind=process-kill suite=group-kill
#[test]
fn no_reply_is_observed_before_wal_sync_and_meta_commit() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        // killed at the sync of the WAL, at the metadata commit and at the publication of the batch `occurrence`:
        // its reply was not observed (the parent saw the replies of the earlier batches only)
        for point in ["wal_synced", "meta_committed", "view_published"] {
            for occurrence in 1..=4usize {
                let (acks, root, dir) = kill_run(point, occurrence, 0);
                assert!(
                    acks.iter().all(|(no, _, _)| *no < occurrence as u64),
                    "{point} #{occurrence}: a reply of the batch in flight was observed: {acks:?}"
                );
                let answer = restart_check(&root, &acks);
                assert!(answer.starts_with("ok "), "{point} #{occurrence}: {answer}");
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

// obligation: I-meta-15 kind=process-kill suite=group-kill
#[test]
fn a_flipped_selector_on_a_real_file_system_is_repaired_by_replaying_the_certified_tail() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let _serial = common::serial();
        for rep in 0..3usize {
            // killed once the third batch's metadata transaction committed: three commits, two replies observed
            let (acks, root, dir) = kill_run("meta_committed", 3, 10 + rep);
            assert_eq!(acks.len(), 2, "the replies seen: {acks:?}");
            // flip the selector of the metadata database in the file the dead process left
            let path = dir.join("data/g09/meta/meta.redb");
            let mut bytes = std::fs::read(&path).expect("the metadata database");
            bytes[9] ^= 1;
            std::fs::write(&path, &bytes).expect("flip the selector");
            let answer = restart_check(&root, &acks);
            assert!(
                answer.starts_with("ok "),
                "after the flip and the restart: {answer}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

// obligation: R11-1 kind=process-kill suite=group-kill
#[test]
fn a_batch_identity_reused_after_its_dedup_window_survives_a_process_kill_and_the_group_reopens() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let _serial = common::serial();
        for point in ["wal_synced", "meta_committed", "view_published"] {
            let harness =
                KillHarness::reexec("group_kill_child_entry").expect("the test binary path");
            let root = common::scratch(&format!("kill-reuse-{point}"));
            let root_str = root.to_str().expect("a UTF-8 scratch path").to_owned();
            // killed while the third append is in flight: the two replies (the batch, then its reuse) were observed
            let seen = harness
                .kill_at_seen(&["killreuse", &root_str, point, "3"].join("|"), point)
                .unwrap_or_else(|e| panic!("{point}: {e}"));
            let acks: Vec<String> = seen
                .iter()
                .filter_map(|l| l.trim().strip_prefix("ACK "))
                .map(|rest| rest.splitn(3, ' ').take(2).collect::<Vec<_>>().join(" "))
                .collect();
            assert_eq!(acks, ["1 1", "1 2"], "{point}: the replies seen");
            let answer = harness
                .run(&["checkreuse", &root_str, "2"].join("|"))
                .unwrap_or_else(|e| panic!("{point}: the fresh process failed: {e}"));
            assert_eq!(answer, "ok", "{point}");
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

/// The recovery witnesses of the process-kill plan: batch 1, a cut, the rejected change of its content, the reuse of its
/// identity after the dedup window and more batches, with the process killed at each named point of each entry in turn.
/// The parent witnesses every reply it received (receipts in full, and the rejection); a fresh process must be served
/// each witnessed entry above the cut with the outcome that was decided, and the public engine must return the
/// acknowledged receipts identically.
// obligation: I-meta-18, R11-1 kind=process-kill suite=group-kill
#[test]
fn rejected_and_acknowledged_entries_are_served_as_decided_after_a_process_kill_past_a_cut_and_a_reuse()
 {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let _serial = common::serial();
        let harness = KillHarness::reexec("group_kill_child_entry").expect("the test binary path");
        let cases = [
            ("wal_synced", 6usize),
            ("meta_committed", 7),
            ("view_published", 6),
            ("reply_sent", 5),
        ];
        for (point, last) in cases {
            for occurrence in 1..=last {
                let root = common::scratch(&format!("kill-rec-{point}-{occurrence}"));
                let root_str = root.to_str().expect("a UTF-8 scratch path").to_owned();
                let seen = harness
                    .kill_at_seen(
                        &["killrec", &root_str, point, &occurrence.to_string()].join("|"),
                        point,
                    )
                    .unwrap_or_else(|e| panic!("{point} #{occurrence}: {e}"));
                // the entries whose reply the client had received: the replies of the entries before the one in flight;
                // at `meta_committed` the cut's own transaction (the removal of the sealed entry's outcome) is the
                // second commit, after entry 1 and before entry 2; at `reply_sent` those through the `occurrence`-th
                // acknowledgement (entries 1, 3, 4, 5, 6)
                let replied = match (point, occurrence) {
                    ("reply_sent", n) => [1usize, 3, 4, 5, 6][n - 1],
                    ("meta_committed", 1) => 0,
                    ("meta_committed", 2) => 1,
                    ("meta_committed", n) => n - 2,
                    (_, n) => n - 1,
                };
                let acks: Vec<(u64, String)> = seen
                    .iter()
                    .filter_map(|l| l.trim().strip_prefix("ACK "))
                    .filter_map(|rest| {
                        let mut fields = rest.split(' ');
                        let (_, index, text) = (fields.next()?, fields.next()?, fields.next()?);
                        Some((index.parse().ok()?, text.to_owned()))
                    })
                    .collect();
                let rejected: Vec<&str> = seen
                    .iter()
                    .filter_map(|l| l.trim().strip_prefix("REJ "))
                    .collect();
                assert_eq!(
                    acks.len(),
                    replied - usize::from(replied >= 2),
                    "{point} #{occurrence}: the replies seen were {seen:?}"
                );
                assert_eq!(
                    rejected.len(),
                    usize::from(replied >= 2),
                    "{point} #{occurrence}: the rejections seen were {seen:?}"
                );
                let acked: Vec<String> = acks
                    .iter()
                    .map(|(index, text)| format!("{index}:{text}"))
                    .collect();
                let answer = harness
                    .run(&["checkrec", &root_str, &acked.join(","), &rejected.join(",")].join("|"))
                    .unwrap_or_else(|e| {
                        panic!("{point} #{occurrence}: the fresh process failed: {e}")
                    });
                assert!(
                    answer.starts_with("ok "),
                    "{point} #{occurrence}: after the restart: {answer}"
                );
                let _ = std::fs::remove_dir_all(root);
            }
        }
    }
}
